<?php
declare(strict_types=1);

/** Funciones compartidas entre scan.php (nmap) y snmp.php (ARP del router). */

function add_event(?int $hostId, string $type, string $detail): void
{
    Db::exec("INSERT INTO events (host_id, type, detail, created_at) VALUES (?,?,?,?)",
        [$hostId, $type, mb_substr($detail, 0, 250), now()]);
}

/** ¿Está la IPv4 dentro del CIDR? */
function ip_in_cidr(string $ip, string $cidr): bool
{
    [$net, $bits] = array_pad(explode('/', $cidr, 2), 2, '32');
    $a = ip2long($ip);
    $b = ip2long($net);
    if ($a === false || $b === false) return false;
    $bits = max(0, min(32, (int)$bits));
    $mask = $bits === 0 ? 0 : ((~0 << (32 - $bits)) & 0xFFFFFFFF);
    return ($a & $mask) === ($b & $mask);
}

/**
 * Fabricante según los 3 primeros bytes de la MAC (usa la base de datos que trae nmap).
 * Si el bit "administrada localmente" está activo, es una MAC privada/aleatoria (típico de celulares).
 */
function oui_vendor(?string $mac): ?string
{
    if (!$mac) return null;
    if (hexdec(substr($mac, 0, 2)) & 0x02) return 'MAC privada (aleatoria)';
    static $map = null;
    if ($map === null) {
        $map = [];
        foreach (['/usr/share/nmap/nmap-mac-prefixes', '/usr/local/share/nmap/nmap-mac-prefixes'] as $f) {
            if (!is_readable($f)) continue;
            foreach (file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
                if ($line === '' || $line[0] === '#') continue;
                $map[substr($line, 0, 6)] = trim(substr($line, 7));
            }
            break;
        }
    }
    return $map[strtoupper(str_replace(':', '', substr($mac, 0, 8)))] ?? null;
}

/** Nombre por DNS inverso, con tope de consultas por ejecución para no demorar. */
function reverse_name(string $ip): ?string
{
    static $n = 0;
    if (++$n > 15) return null;
    $name = @gethostbyaddr($ip);
    return ($name && $name !== $ip) ? $name : null;
}

function upsert_host(int $subnetId, string $ip, ?string $mac, ?string $vendor, ?string $name, ?string $via = null): void
{
    $now = now();
    $cur = Db::one("SELECT * FROM hosts WHERE ip = ?", [$ip]);

    if (!$cur) {
        Db::exec("INSERT INTO hosts (subnet_id, ip, mac, vendor, hostname, status, first_seen, last_seen, last_changed)
                  VALUES (?,?,?,?,?, 'up', ?,?,?)", [$subnetId, $ip, $mac, $vendor, $name, $now, $now, $now]);
        add_event(Db::lastId(), 'new', "Nuevo host $ip" . ($name ? " ($name)" : '') . ($vendor ? " [$vendor]" : '')
            . ($via ? " · detectado por $via" : ''));
        return;
    }

    $changed = $cur['last_changed'];
    if ($cur['status'] === 'down') {
        add_event((int)$cur['id'], 'up', "$ip volvió a responder");
        $changed = $now;
    }
    // La MAC de un mismo IP cambió: puede ser reemplazo de equipo, MAC aleatoria o conflicto de IP
    if ($mac && $cur['mac'] && $cur['mac'] !== $mac) {
        add_event((int)$cur['id'], 'mac_changed', "$ip cambió de MAC {$cur['mac']} a $mac");
        $changed = $now;
    }

    Db::exec("UPDATE hosts SET subnet_id=?, status='up', last_seen=?, last_changed=?,
                     mac = COALESCE(?, mac), vendor = COALESCE(?, vendor), hostname = COALESCE(?, hostname)
              WHERE id=?", [$subnetId, $now, $changed, $mac, $vendor, $name, $cur['id']]);
}

/**
 * Segunda fuente de descubrimiento: la tabla ARP del router.
 * Agrega los equipos que nmap no vio (p. ej. celulares con la pantalla apagada) y mantiene
 * como activos los que el router sigue viendo. Solo considera IP que caen en alguna subred configurada.
 * Devuelve [agregados, actualizados].
 */
function import_arp_hosts(array $arp, string $via): array
{
    $subnets = Db::all("SELECT id, cidr FROM subnets WHERE enabled = 1");
    $own = [];
    foreach (Db::all("SELECT ip FROM switches") as $r) $own[$r['ip']] = true;
    foreach (Db::all("SELECT ip FROM device_ips") as $r) $own[$r['ip']] = true;
    $ifMac = [];
    foreach (Db::all("SELECT mac FROM ifaces") as $r) $ifMac[$r['mac']] = true;

    $added = $updated = 0;
    foreach ($arp as $ip => [$mac, $ifx]) {
        $ip = (string)$ip;
        if (isset($own[$ip]) || isset($ifMac[$mac])) continue;       // son el propio router/switch
        $sid = null;
        foreach ($subnets as $s) {
            if (ip_in_cidr($ip, $s['cidr'])) { $sid = (int)$s['id']; break; }
        }
        if ($sid === null) continue;                                  // p. ej. el gateway del proveedor en la WAN
        $exists = Db::val("SELECT id FROM hosts WHERE ip = ?", [$ip]);
        upsert_host($sid, $ip, $mac, oui_vendor($mac), $exists ? null : reverse_name($ip), $via);
        $exists ? $updated++ : $added++;
    }
    return [$added, $updated];
}
