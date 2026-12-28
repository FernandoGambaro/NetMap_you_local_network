#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Consulta por SNMP v2c cada equipo de la tabla `switches` (role = switch | router) y guarda:
 *   - interfaces con su MAC y las IP propias del equipo  -> identifican al router/switch en el mapa
 *   - tabla de MACs por puerto (FDB, solo switches)       -> qué equipo está en qué puerto
 *   - vecinos LLDP                                        -> enlaces entre equipos de red
 *   - tabla ARP (routers / equipos L3)                    -> IP, MAC e interfaz de cada host
 *
 * Requiere el paquete `snmp` (snmpbulkwalk). Usa OIDs numéricos: no necesita MIBs.
 */
if (PHP_SAPI !== 'cli') { exit('Solo CLI'); }
require __DIR__ . '/../lib/bootstrap.php';
require __DIR__ . '/../lib/hosts.php';

$devices = Db::all("SELECT * FROM switches WHERE enabled = 1");
if (!$devices) { logmsg('No hay equipos en la tabla switches.'); exit(0); }

foreach ($devices as $sw) {
    logmsg("Consultando {$sw['name']} ({$sw['ip']}) [" . ($sw['role'] ?? 'switch') . ']');
    Db::exec("INSERT INTO scans (kind, started_at) VALUES ('snmp', ?)", [now()]);
    $scanId = Db::lastId();
    try {
        poll_device($sw);
        Db::exec("UPDATE switches SET last_poll=?, last_error=NULL WHERE id=?", [now(), $sw['id']]);
        Db::exec("UPDATE scans SET finished_at=?, status='ok' WHERE id=?", [now(), $scanId]);
    } catch (Throwable $e) {
        logmsg('  ERROR: ' . $e->getMessage());
        Db::exec("UPDATE switches SET last_error=? WHERE id=?", [mb_substr($e->getMessage(), 0, 250), $sw['id']]);
        Db::exec("UPDATE scans SET finished_at=?, status='error', message=? WHERE id=?",
            [now(), mb_substr($e->getMessage(), 0, 250), $scanId]);
    }
}

/* ------------------------------------------------------------------ */

/** snmpbulkwalk -> [ '.1.3.6...' => 'valor' ] */
function snmp_walk(array $sw, string $oid): array
{
    global $CFG;
    $cmd = [$CFG['snmpwalk'], '-v2c', '-c', $sw['community'],
            '-On', '-Oq', '-t', '3', '-r', '1', $sw['ip'], $oid];
    [$out, $err, $code] = run_cmd($cmd, 180);
    if ($out === '' && $code !== 0) throw new RuntimeException("SNMP $oid: " . ($err ?: "código $code"));
    $res = [];
    foreach (explode("\n", $out) as $line) {
        $line = trim($line);
        if (!preg_match('/^(\.[\d.]+)\s+(.*)$/', $line, $m)) continue;
        if (stripos($m[2], 'No Such') === 0 || stripos($m[2], 'No more') === 0) continue;
        $res[$m[1]] = trim($m[2], "\" \t");
    }
    return $res;
}

/** Partes del OID que quedan después de $base (que empieza con punto). */
function oid_suffix(string $oid, string $base): array
{
    return explode('.', ltrim(substr($oid, strlen($base)), '.'));
}

/** Tabla indexada por un solo número: [ índice => valor ] */
function index_map(array $sw, string $base): array
{
    $res = [];
    foreach (snmp_walk($sw, ltrim($base, '.')) as $oid => $v) {
        $res[(int)oid_suffix($oid, $base)[0]] = $v;
    }
    return $res;
}

function mac_from_parts(array $p): ?string
{
    if (count($p) !== 6) return null;
    foreach ($p as $n) if (!ctype_digit($n) || (int)$n > 255) return null;
    return sprintf('%02X:%02X:%02X:%02X:%02X:%02X', ...array_map('intval', $p));
}

function usable_mac(?string $mac): bool
{
    return $mac !== null && $mac !== '00:00:00:00:00:00' && $mac !== 'FF:FF:FF:FF:FF:FF';
}

function poll_device(array $sw): void
{
    $isRouter = ($sw['role'] ?? 'switch') === 'router';
    $now = now();

    $sys = snmp_walk($sw, '1.3.6.1.2.1.1.5');
    $sysname = $sys ? reset($sys) : null;

    // ---- nombres de interfaz (en routers se añade la descripción, ej. "igb1 · LAN") ----
    $ifName = index_map($sw, '.1.3.6.1.2.1.31.1.1.1.1');
    if (!$ifName) $ifName = index_map($sw, '.1.3.6.1.2.1.2.2.1.2');
    $ifAlias = [];
    if ($isRouter) {
        try { $ifAlias = index_map($sw, '.1.3.6.1.2.1.31.1.1.1.18'); } catch (Throwable $e) { /* opcional */ }
    }
    $portName = function (int $i) use ($ifName, $ifAlias): string {
        $n = $ifName[$i] ?? "if$i";
        $a = $ifAlias[$i] ?? '';
        return mb_substr(($a !== '' && $a !== $n) ? "$n · $a" : $n, 0, 60);
    };

    // ---- MAC de cada interfaz ----
    $ifaceRows = [];
    try {
        foreach (index_map($sw, '.1.3.6.1.2.1.2.2.1.6') as $i => $v) {
            $mac = norm_mac($v);
            if (usable_mac($mac)) $ifaceRows[] = [$sw['id'], $i, $portName($i), $mac, $now];
        }
    } catch (Throwable $e) { /* opcional */ }

    // ---- IP propias del equipo (ipAdEntIfIndex: el índice del OID es la IP) ----
    $ipRows = [];
    try {
        $B = '.1.3.6.1.2.1.4.20.1.2';
        foreach (snmp_walk($sw, ltrim($B, '.')) as $oid => $v) {
            $p = oid_suffix($oid, $B);
            if (count($p) !== 4) continue;
            $ip = implode('.', $p);
            if (str_starts_with($ip, '127.')) continue;
            $ipRows[] = [$sw['id'], $ip, (int)$v, $now];
        }
    } catch (Throwable $e) { /* opcional */ }

    // ---- FDB: MAC por puerto (solo switches) ----
    $fdbRows = [];
    if (!$isRouter) {
        $bp2if = [];
        $B = '.1.3.6.1.2.1.17.1.4.1.2';
        foreach (snmp_walk($sw, ltrim($B, '.')) as $oid => $v) $bp2if[(int)oid_suffix($oid, $B)[0]] = (int)$v;

        $fdb = [];
        $B = '.1.3.6.1.2.1.17.7.1.2.2.1.2';          // Q-BRIDGE: vlan.mac
        foreach (snmp_walk($sw, ltrim($B, '.')) as $oid => $bport) {
            $p = oid_suffix($oid, $B);
            $vlan = (int)array_shift($p);
            $mac = mac_from_parts($p);
            if ($mac && (int)$bport > 0) $fdb[] = [$mac, $vlan, (int)$bport];
        }
        if (!$fdb) {
            $B = '.1.3.6.1.2.1.17.4.3.1.2';          // BRIDGE clásico: mac
            foreach (snmp_walk($sw, ltrim($B, '.')) as $oid => $bport) {
                $mac = mac_from_parts(oid_suffix($oid, $B));
                if ($mac && (int)$bport > 0) $fdb[] = [$mac, 0, (int)$bport];
            }
        }
        foreach ($fdb as [$mac, $vlan, $bport]) {
            $if = $bp2if[$bport] ?? $bport;
            $fdbRows[] = [$sw['id'], $mac, $vlan, $if, $portName($if), $now];
        }
    }

    // ---- LLDP: vecinos remotos ----
    $B = '.1.0.8802.1.1.2.1.4.1.1';
    $cols = [5 => 'chassis', 7 => 'portid', 8 => 'portdesc', 9 => 'sysname'];
    $lldp = [];
    foreach ($cols as $col => $key) {
        try {
            foreach (snmp_walk($sw, ltrim("$B.$col", '.')) as $oid => $v) {
                $p = oid_suffix($oid, "$B.$col");       // timeMark.localPortNum.remIndex
                if (count($p) < 3) continue;
                $lldp["{$p[1]}.{$p[2]}"][$key] = $v;
                $lldp["{$p[1]}.{$p[2]}"]['local'] = (int)$p[1];
            }
        } catch (Throwable $e) { /* puede no soportar LLDP */ }
    }

    // ---- ARP (routers / L3): ipNetToMedia y, si está vacío, ipNetToPhysical ----
    $arp = [];                                           // ip => [mac, ifIndex]
    try {
        $B = '.1.3.6.1.2.1.4.22.1.2';
        foreach (snmp_walk($sw, ltrim($B, '.')) as $oid => $v) {
            $p = oid_suffix($oid, $B);                  // ifIndex.a.b.c.d
            if (count($p) !== 5) continue;
            $mac = norm_mac($v);
            if (usable_mac($mac)) $arp[implode('.', array_slice($p, 1))] = [$mac, (int)$p[0]];
        }
        if (!$arp) {
            $B = '.1.3.6.1.2.1.4.35.1.4';               // ifIndex.tipo.largo.a.b.c.d
            foreach (snmp_walk($sw, ltrim($B, '.')) as $oid => $v) {
                $p = oid_suffix($oid, $B);
                if (count($p) !== 7 || $p[1] !== '1' || $p[2] !== '4') continue;
                $mac = norm_mac($v);
                if (usable_mac($mac)) $arp[implode('.', array_slice($p, 3))] = [$mac, (int)$p[0]];
            }
        }
    } catch (Throwable $e) { /* normal en switches L2 */ }

    // ================= guardar: upsert y luego borrar lo que ya no aparece =================
    Db::exec("UPDATE switches SET sysname=? WHERE id=?", [$sysname, $sw['id']]);

    $sync = function (string $tabla, array $cols, array $rows) use ($sw, $now): void {
        if ($rows) Db::upsertMany($tabla, $cols, $rows);
        Db::exec("DELETE FROM `$tabla` WHERE switch_id=? AND last_seen < ?", [$sw['id'], $now]);
    };

    $sync('mac_table', ['switch_id', 'mac', 'vlan', 'if_index', 'port_name', 'last_seen'], $fdbRows);

    // Memoria del último puerto conocido de cada MAC (los celulares y equipos inactivos salen de la FDB en minutos)
    if ($fdbRows) {
        Db::upsertMany('mac_memory', ['switch_id', 'mac', 'if_index', 'port_name', 'last_seen'],
            array_map(fn($r) => [$r[0], $r[1], $r[3], $r[4], $r[5]], $fdbRows));
    }
    Db::exec("DELETE FROM mac_memory WHERE last_seen < ?", [date('Y-m-d H:i:s', time() - 30 * 86400)]);
    $sync('ifaces', ['switch_id', 'if_index', 'name', 'mac', 'last_seen'], $ifaceRows);
    $sync('device_ips', ['switch_id', 'ip', 'if_index', 'last_seen'], $ipRows);

    $rows = [];
    foreach ($lldp as $key => $n) {
        $local = (int)($n['local'] ?? 0);
        $remoteMac = norm_mac($n['chassis'] ?? null, true);
        $rows[] = [$sw['id'], (string)$key, $local, $portName($local),
                   ($n['sysname'] ?? '') ?: null,
                   ($n['portdesc'] ?? '') ?: ($n['portid'] ?? null),
                   $remoteMac, $now];
    }
    $sync('links', ['switch_id', 'lldp_key', 'if_index', 'port_name', 'remote_name', 'remote_port', 'remote_mac', 'last_seen'], $rows);

    $rows = [];
    $filled = 0;
    foreach ($arp as $ip => [$mac, $ifx]) {
        $rows[] = [$sw['id'], $ip, $mac, $ifx, $portName($ifx), $now];
        // Completar la MAC de hosts que nmap no pudo ver (otras subredes)
        $filled += Db::exec("UPDATE hosts SET mac=? WHERE ip=? AND mac IS NULL", [$mac, $ip]);
    }
    $sync('arp', ['switch_id', 'ip', 'mac', 'if_index', 'port_name', 'last_seen'], $rows);

    // Segunda fuente de descubrimiento: los equipos que ve el router
    $addedArp = 0;
    if ($isRouter && $arp) {
        [$addedArp, $touched] = import_arp_hosts($arp, 'el router');
    }

    logmsg('  interfaces: ' . count($ifaceRows) . ', IP propias: ' . count($ipRows) . ', MACs en puertos: ' . count($fdbRows)
        . ', vecinos LLDP: ' . count($lldp) . ', ARP: ' . count($arp) . " (MAC completadas: $filled)"
        . ($isRouter ? ", equipos nuevos desde ARP: $addedArp" : ''));
}
