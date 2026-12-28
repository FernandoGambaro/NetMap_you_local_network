#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Consulta a cada Access Point de config.php ('wifi_aps') qué MAC tiene asociadas por WiFi
 * (usa ap/tplink_wifi.py) y lo guarda en wifi_clients. Con eso el mapa cuelga esos equipos del AP.
 */
if (PHP_SAPI !== 'cli') {
    exit('Solo CLI');
}
require __DIR__ . '/../lib/bootstrap.php';
require __DIR__ . '/../lib/hosts.php';

$aps = $CFG['wifi_aps'] ?? [];
if (!$aps) {
    logmsg("No hay access points en config.php (clave 'wifi_aps').");
    exit(0);
}

foreach ($aps as $ap) {
    logmsg("Consultando clientes WiFi de {$ap['ip']}");
    $cmd = [
        $CFG['python'] ?? '/usr/bin/python3',
        $ap['script'],
        '--config',
        $ap['config'],
        '--keepalive',
        '--pause',
        '1.5',
        '--json',
    ];
    [$out, $err, $code] = run_cmd($cmd, 120);
    $j = json_decode($out, true);
    if (!is_array($j) || empty($j['ok'])) {
        logmsg('  ERROR: ' . ($j['error'] ?? ($err ?: "código $code")));
        continue;
    }

    $now = now();
    $rows = [];
    foreach ($j['clients'] ?? [] as $c) {
        $mac = norm_mac($c['mac'] ?? null);
        if (!$mac)
            continue;
        $name = trim((string) ($c['hostname'] ?? ''));
        // (en TP-Link, X_TP_HostName suele traer el nombre de la interfaz: 'wlan0', no el del equipo)
        if ($name === '' || preg_match('/^wlan\d+$/i', $name) || in_array(strtolower($name), ['unknown', '--', '*', '-'], true))
            $name = '';
        $rows[] = [
            $ap['ip'],
            $mac,
            $name !== '' ? mb_substr($name, 0, 120) : null,
            (int) ($c['rx_packets'] ?? 0),
            (int) ($c['tx_packets'] ?? 0),
            $now
        ];
        // Si el equipo ya existe y no tiene nombre, usar el que informa el AP
        if ($name !== '') {
            Db::exec("UPDATE hosts SET hostname=? WHERE mac=? AND (hostname IS NULL OR hostname='')", [mb_substr($name, 0, 255), $mac]);
        }
    }
    if ($rows) {
        Db::upsertMany('wifi_clients', ['ap_ip', 'mac', 'hostname', 'rx', 'tx', 'last_seen'], $rows);
        foreach ($rows as $r) {
            [, $mac, , , , $seen] = $r;
            Db::exec(
                "UPDATE hosts SET status='up', last_seen=? WHERE mac=? AND (last_seen IS NULL OR last_seen < ?)",
                [$seen, $mac, $seen]
            );
        }
    }
    Db::exec("DELETE FROM wifi_clients WHERE last_seen < ?", [date('Y-m-d H:i:s', time() - 7 * 86400)]);
    logmsg('  clientes WiFi asociados: ' . count($rows));
    if (($j['logout_ok'] ?? null) === false) {
        logmsg('  AVISO: el AP no confirmó el cierre de sesión (respondió: ' . ($j['logout_reply'] ?? '') . '). Si se repite, puede acabar dando error 500.');
    }
}