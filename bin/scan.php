#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Uso:
 *   php scan.php discover   -> detecta hosts activos (rápido, cada 10-15 min)
 *   php scan.php ports      -> detecta puertos/servicios de los hosts activos (más lento, 1 vez al día)
 *   php scan.php ports --os -> igual, con detección de sistema operativo
 */
if (PHP_SAPI !== 'cli') {
    exit('Solo CLI');
}
require __DIR__ . '/../lib/bootstrap.php';
require __DIR__ . '/../lib/hosts.php';

$mode = $argv[1] ?? 'discover';
$withOs = in_array('--os', $argv, true);

if (!in_array($mode, ['discover', 'ports'], true)) {
    fwrite(STDERR, "Modo inválido. Usar: discover | ports\n");
    exit(1);
}

$subnets = Db::all("SELECT * FROM subnets WHERE enabled = 1");
if (!$subnets) {
    logmsg('No hay subredes habilitadas en la tabla subnets.');
    exit(0);
}

foreach ($subnets as $s) {
    try {
        $mode === 'discover' ? discover($s) : scan_ports($s, $withOs);
    } catch (Throwable $e) {
        logmsg("ERROR en {$s['cidr']}: " . $e->getMessage());
    }
}

/* ------------------------------------------------------------------ */

function nmap_base(): array
{
    global $CFG;
    $cmd = [$CFG['nmap']];
    if (!empty($CFG['privileged']))
        $cmd[] = '--privileged';
    return $cmd;
}

function scan_start(string $kind, int $subnetId): int
{
    Db::exec("INSERT INTO scans (kind, subnet_id, started_at) VALUES (?,?,?)", [$kind, $subnetId, now()]);
    return Db::lastId();
}

function scan_end(int $id, string $status, ?int $up, ?string $msg = null): void
{
    Db::exec(
        "UPDATE scans SET finished_at=?, status=?, hosts_up=?, message=? WHERE id=?",
        [now(), $status, $up, $msg ? mb_substr($msg, 0, 250) : null, $id]
    );
}

function discover(array $s): void
{
    logmsg("Descubriendo {$s['cidr']} ({$s['name']})");
    $scanId = scan_start('discover', (int) $s['id']);
    $started = now();

    // -sn: solo descubrimiento. -R: resolver DNS inverso. En la misma LAN nmap usa ARP y obtiene la MAC.
    $cmd = array_merge(nmap_base(), ['-sn', '-R', '-oX', '-', $s['cidr']]);
    [$xml, $err, $code] = run_cmd($cmd, 600);
    if ($code !== 0 || $xml === '') {
        scan_end($scanId, 'error', null, "nmap código $code: $err");
        throw new RuntimeException("nmap falló: $err");
    }

    $doc = simplexml_load_string($xml);
    if ($doc === false) {
        scan_end($scanId, 'error', null, 'XML inválido');
        throw new RuntimeException('XML de nmap inválido');
    }

    $up = 0;
    foreach ($doc->host as $h) {
        if ((string) $h->status['state'] !== 'up')
            continue;
        $ip = $mac = $vendor = $name = null;
        foreach ($h->address as $a) {
            $t = (string) $a['addrtype'];
            if ($t === 'ipv4')
                $ip = (string) $a['addr'];
            if ($t === 'mac') {
                $mac = norm_mac((string) $a['addr']);
                $vendor = (string) $a['vendor'] ?: null;
            }
        }
        if (!$ip)
            continue;
        if (isset($h->hostnames->hostname[0]))
            $name = (string) $h->hostnames->hostname[0]['name'];
        $up++;
        upsert_host((int) $s['id'], $ip, $mac, $vendor, $name);
    }

    // Hosts de esta subred que ya no respondieron en este escaneo -> down
    // (no se dan por caídos los que el router ve en ARP o el AP reporta en wifi_clients recientemente)
    $arpCutoff = date('Y-m-d H:i:s', time() - 900);
    $wifiCutoff = date('Y-m-d H:i:s', time() - 1200);
    $gone = Db::all(
        "SELECT h.id, h.ip FROM hosts h
          WHERE h.subnet_id=? AND h.status='up' AND h.last_seen < ?
            AND NOT EXISTS (SELECT 1 FROM arp a WHERE a.ip = h.ip AND a.last_seen >= ?)
            AND NOT EXISTS (
                SELECT 1 FROM wifi_clients w
                 WHERE w.mac IS NOT NULL AND h.mac IS NOT NULL
                   AND UPPER(w.mac) = UPPER(h.mac) AND w.last_seen >= ?
            )",
        [$s['id'], $started, $arpCutoff, $wifiCutoff]
    );
    foreach ($gone as $g) {
        Db::exec("UPDATE hosts SET status='down', last_changed=? WHERE id=?", [now(), $g['id']]);
        add_event((int) $g['id'], 'down', "{$g['ip']} dejó de responder");
    }

    scan_end($scanId, 'ok', $up);
    logmsg("  $up hosts activos, " . count($gone) . ' caídos');
}

function scan_ports(array $s, bool $withOs): void
{
    global $CFG;
    $hosts = Db::all("SELECT id, ip FROM hosts WHERE subnet_id=? AND status='up'", [$s['id']]);
    if (!$hosts) {
        logmsg("Sin hosts activos en {$s['cidr']}; ejecutar discover primero.");
        return;
    }

    logmsg("Escaneando servicios en {$s['cidr']} (" . count($hosts) . ' hosts)');
    $scanId = scan_start('ports', (int) $s['id']);
    $started = now();
    $byIp = array_column($hosts, 'id', 'ip');

    $cmd = array_merge(nmap_base(), [
        '-sV',
        '--version-light',
        '-T4',
        '-Pn',
        '--top-ports',
        (string) ($CFG['top_ports'] ?? 200),
        '-oX',
        '-'
    ]);
    if ($withOs)
        $cmd[] = '-O';
    $cmd = array_merge($cmd, array_keys($byIp));

    [$xml, $err, $code] = run_cmd($cmd, 3600);
    $doc = $xml !== '' ? simplexml_load_string($xml) : false;
    if ($doc === false) {
        scan_end($scanId, 'error', null, "nmap código $code: $err");
        throw new RuntimeException("nmap falló: $err");
    }

    $now = now();
    foreach ($doc->host as $h) {
        $ip = null;
        foreach ($h->address as $a)
            if ((string) $a['addrtype'] === 'ipv4')
                $ip = (string) $a['addr'];
        if (!$ip || !isset($byIp[$ip]))
            continue;
        $hostId = (int) $byIp[$ip];

        if ($withOs && isset($h->os->osmatch[0])) {
            Db::exec("UPDATE hosts SET os=? WHERE id=?", [(string) $h->os->osmatch[0]['name'], $hostId]);
        }

        foreach ($h->ports->port ?? [] as $p) {
            if ((string) $p->state['state'] !== 'open')
                continue;
            $svc = $p->service;
            Db::exec("INSERT INTO services (host_id, port, proto, name, product, version, is_open, first_seen, last_seen)
                      VALUES (?,?,?,?,?,?,1,?,?)
                      ON DUPLICATE KEY UPDATE name=VALUES(name), product=VALUES(product),
                          version=VALUES(version), is_open=1, last_seen=VALUES(last_seen)",
                [
                    $hostId,
                    (int) $p['portid'],
                    (string) $p['protocol'],
                    $svc ? ((string) $svc['name'] ?: null) : null,
                    $svc ? ((string) $svc['product'] ?: null) : null,
                    $svc ? ((string) $svc['version'] ?: null) : null,
                    $now,
                    $now
                ]
            );
        }
    }

    // Servicios que ya no se vieron abiertos en estos hosts
    foreach ($hosts as $h) {
        Db::exec("UPDATE services SET is_open=0 WHERE host_id=? AND last_seen < ?", [$h['id'], $started]);
    }

    scan_end($scanId, 'ok', count($hosts));
    logmsg('  listo');
}