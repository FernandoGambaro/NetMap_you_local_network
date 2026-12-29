<?php
declare(strict_types=1);

require __DIR__ . '/../lib/bootstrap.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

const BUILTIN_ICONS = [
    'pc',
    'laptop',
    'server',
    'nas',
    'printer',
    'camera',
    'phone',
    'ipphone',
    'ap',
    'router',
    'switch',
    'firewall',
    'proxy',
    'tv',
    'iot',
    'generic'
];
const ICON_DIR = __DIR__ . '/icons';

/**
 * Devuelve el id de la subred cuyo CIDR contiene a $ip (o null si no coincide).
 */
function subnet_id_for_ip(string $ip, array $subnets): ?int
{
    $ipLong = ip2long($ip);
    if ($ipLong === false) {
        return null;
    }

    $bestId = null;
    $bestPrefix = -1;

    foreach ($subnets as $s) {
        $cidr = trim((string) ($s['cidr'] ?? ''));
        if ($cidr === '' || !str_contains($cidr, '/')) {
            continue;
        }
        [$netIp, $prefixStr] = explode('/', $cidr, 2);
        $netLong = ip2long(trim($netIp));
        $prefix = (int) $prefixStr;
        if ($netLong === false || $prefix < 0 || $prefix > 32) {
            continue;
        }

        $mask = $prefix === 0 ? 0 : (-1 << (32 - $prefix));
        if (($ipLong & $mask) === ($netLong & $mask) && $prefix > $bestPrefix) {
            $bestPrefix = $prefix;
            $bestId = (int) $s['id'];
        }
    }

    return $bestId;
}

function out($data, int $code = 200): never
{
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

try {
    switch ($_GET['a'] ?? '') {

        case 'summary':
            out([
                'hosts_up' => (int) Db::val("SELECT COUNT(*) FROM hosts WHERE status='up'"),
                'hosts_down' => (int) Db::val("SELECT COUNT(*) FROM hosts WHERE status='down'"),
                'switches' => (int) Db::val("SELECT COUNT(*) FROM switches WHERE enabled=1"),
                'last_discover' => Db::val("SELECT MAX(finished_at) FROM scans WHERE kind='discover' AND status='ok'"),
                'last_ports' => Db::val("SELECT MAX(finished_at) FROM scans WHERE kind='ports' AND status='ok'"),
                'last_snmp' => Db::val("SELECT MAX(finished_at) FROM scans WHERE kind='snmp' AND status='ok'"),
                'switch_errors' => Db::all("SELECT name, last_error FROM switches WHERE last_error IS NOT NULL"),
            ]);

        case 'hosts':
            $rows = Db::all("SELECT h.id, h.ip, h.mac, h.vendor, h.hostname, h.label, h.kind, h.location, h.icon, h.os,
                                    h.status, h.last_seen, h.first_seen, s.name AS subnet
                             FROM hosts h JOIN subnets s ON s.id = h.subnet_id
                             ORDER BY INET_ATON(h.ip)");
            $cnt = array_column(Db::all("SELECT host_id, COUNT(*) AS c FROM services WHERE is_open = 1 GROUP BY host_id"), 'c', 'host_id');
            $own = device_ip_map();
            foreach ($rows as &$r) {
                $r['open_ports'] = (int) ($cnt[$r['id']] ?? 0);
                $r['device'] = $own[$r['ip']] ?? null;      // si esta IP es de un router/switch conocido
            }
            unset($r);
            out($rows);

        case 'host':
            $h = host_detail((int) ($_GET['id'] ?? 0));
            if (!$h)
                out(['error' => 'No existe'], 404);
            out($h);

        case 'device':
            // Nunca se devuelve la comunidad SNMP
            $d = Db::one("SELECT id, name, ip, role, sysname, icon, link_to, link_port, enabled, last_poll, last_error
                          FROM switches WHERE id=?", [(int) ($_GET['id'] ?? 0)]);
            if (!$d)
                out(['error' => 'No existe'], 404);
            $d['n_ifaces'] = (int) Db::val("SELECT COUNT(*) FROM ifaces WHERE switch_id=?", [$d['id']]);
            $d['n_macs'] = (int) Db::val("SELECT COUNT(*) FROM mac_table WHERE switch_id=?", [$d['id']]);
            $d['n_arp'] = (int) Db::val("SELECT COUNT(*) FROM arp WHERE switch_id=?", [$d['id']]);
            $d['n_lldp'] = (int) Db::val("SELECT COUNT(*) FROM links WHERE switch_id=?", [$d['id']]);

            $hostId = (int) Db::val("SELECT id FROM hosts WHERE ip=? ORDER BY id ASC LIMIT 1", [$d['ip']]);
            if (!$hostId) {
                $hostId = (int) Db::val("
                    SELECT h.id FROM hosts h
                    JOIN ifaces i ON UPPER(i.mac) = UPPER(h.mac)
                    WHERE i.switch_id = ? AND h.mac IS NOT NULL
                    ORDER BY h.id ASC LIMIT 1", [$d['id']]);
            }
            $d['host_id'] = $hostId ?: null;
            $d['services'] = $hostId
                ? Db::all("SELECT port, proto, name, product, version, last_seen FROM services
                           WHERE host_id=? AND is_open=1 ORDER BY port", [$hostId])
                : [];
            out($d);

        case 'icons':       // imágenes propias que se hayan copiado a web/icons
            $files = [];
            foreach (glob(ICON_DIR . '/*') ?: [] as $f) {
                $n = basename($f);
                if (is_file($f) && preg_match('/^[\w.\-]{1,60}\.(png|jpe?g|svg|webp|gif)$/i', $n))
                    $files[] = $n;
            }
            sort($files);
            out($files);

        case 'events':
            out(Db::all("SELECT e.id, e.type, e.detail, e.created_at, e.host_id
                         FROM events e ORDER BY e.id DESC LIMIT 100"));

        case 'graph':
            out(build_graph());

        // ---------- escritura (solo POST, ver write_guard) ----------
        case 'host_update':
            $in = write_guard();
            $id = (int) ($in['id'] ?? 0);
            if (!Db::val("SELECT id FROM hosts WHERE id=?", [$id]))
                out(['error' => 'No existe'], 404);
            Db::exec("UPDATE hosts SET label=?, kind=?, location=?, notes=?, icon=?, link_to=?, link_port=? WHERE id=?", [
                clean($in['label'] ?? null, 120),
                clean($in['kind'] ?? null, 40),
                clean($in['location'] ?? null, 120),
                clean($in['notes'] ?? null, 2000),
                valid_icon($in['icon'] ?? null),
                valid_link($in['link_to'] ?? null, 'h' . $id),
                clean($in['link_port'] ?? null, 60),
                $id,
            ]);
            out(['ok' => true]);

        case 'device_update':
            $in = write_guard();
            $id = (int) ($in['id'] ?? 0);
            if (!Db::val("SELECT id FROM switches WHERE id=?", [$id]))
                out(['error' => 'No existe'], 404);
            $name = clean($in['name'] ?? null, 80);
            if ($name === null)
                out(['error' => 'El nombre es obligatorio'], 400);
            $role = ($in['role'] ?? '') === 'router' ? 'router' : 'switch';
            Db::exec("UPDATE switches SET name=?, role=?, icon=?, link_to=?, link_port=? WHERE id=?", [
                $name,
                $role,
                valid_icon($in['icon'] ?? null),
                valid_link($in['link_to'] ?? null, 'sw' . $id),
                clean($in['link_port'] ?? null, 60),
                $id,
            ]);
            out(['ok' => true]);

        case 'host_delete':
            $in = write_guard();
            $id = (int) ($in['id'] ?? 0);
            $ip = Db::val("SELECT ip FROM hosts WHERE id=?", [$id]);
            if (!$ip)
                out(['error' => 'No existe'], 404);
            Db::exec("DELETE FROM hosts WHERE id=?", [$id]);   // servicios se borran en cascada
            // Quitar conexiones manuales que apuntaban a este equipo
            Db::exec("UPDATE hosts SET link_to=NULL, link_port=NULL WHERE link_to=?", ['h' . $id]);
            Db::exec("UPDATE switches SET link_to=NULL, link_port=NULL WHERE link_to=?", ['h' . $id]);
            out(['ok' => true, 'ip' => $ip]);

        case 'hosts_delete_down':
            write_guard();
            // Las conexiones manuales que apuntaban a equipos borrados se ignoran al dibujar el mapa
            out(['ok' => true, 'deleted' => Db::exec("DELETE FROM hosts WHERE status='down'")]);

        default:
            out(['error' => 'Acción desconocida'], 400);
    }
} catch (Throwable $e) {
    error_log('netmap api: ' . $e->getMessage());
    $m = $e->getMessage();
    if (stripos($m, 'Unknown column') !== false || stripos($m, "doesn't exist") !== false) {
        out(['error' => 'La base de datos está desactualizada. Ejecuta en el servidor: php bin/migrate.php'], 500);
    }
    out(['error' => 'Error interno (revisa el log de errores)'], 500);
}

/* ===================================================================== */

/** IP => nombre de dispositivo, para las IP que pertenecen a un router/switch conocido */
function device_ip_map(): array
{
    $m = [];
    foreach (Db::all("SELECT name, ip FROM switches") as $d)
        $m[$d['ip']] = $d['name'];
    foreach (Db::all("SELECT d.ip, s.name FROM device_ips d JOIN switches s ON s.id = d.switch_id") as $r)
        $m[$r['ip']] = $r['name'];
    return $m;
}

function host_detail(int $id): ?array
{
    $h = Db::one("SELECT h.*, s.name AS subnet, s.cidr FROM hosts h JOIN subnets s ON s.id=h.subnet_id WHERE h.id=?", [$id]);
    if (!$h)
        return null;
    $h['services'] = Db::all("SELECT port, proto, name, product, version, last_seen FROM services
                              WHERE host_id=? AND is_open=1 ORDER BY port", [$id]);
    $h['ports_seen'] = $h['mac'] ? Db::all("
        SELECT sw.name AS switch_name, m.port_name, m.vlan, m.last_seen
        FROM mac_table m JOIN switches sw ON sw.id = m.switch_id
        WHERE UPPER(m.mac) = UPPER(?)", [$h['mac']]) : [];
    $h['events'] = Db::all("SELECT type, detail, created_at FROM events WHERE host_id=? ORDER BY id DESC LIMIT 20", [$id]);
    return $h;
}

/**
 * Protección de las acciones que modifican datos. El navegador envía la clave de Apache
 * (Basic Auth) automáticamente, así que exigimos además:
 *   - método POST con JSON
 *   - cabecera propia X-NetMap (una web ajena no puede enviarla sin permiso CORS)
 *   - si hay Origin, que sea este mismo sitio
 */
function write_guard(): array
{
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST')
        out(['error' => 'Método no permitido'], 405);
    if (($_SERVER['HTTP_X_NETMAP'] ?? '') !== '1')
        out(['error' => 'Petición no válida'], 403);
    $origin = $_SERVER['HTTP_ORIGIN'] ?? '';
    if ($origin !== '') {
        $oh = parse_url($origin, PHP_URL_HOST);
        $hh = parse_url('//' . ($_SERVER['HTTP_HOST'] ?? ''), PHP_URL_HOST);
        if (!$oh || !$hh || strcasecmp($oh, $hh) !== 0)
            out(['error' => 'Origen no permitido'], 403);
    }
    $in = json_decode((string) file_get_contents('php://input'), true);
    if (!is_array($in))
        out(['error' => 'Cuerpo inválido'], 400);
    return $in;
}

/** Texto libre: sin caracteres de control, recortado; vacío => NULL */
function clean($v, int $max): ?string
{
    if (!is_string($v))
        return null;
    $v = trim((string) preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $v));
    return $v === '' ? null : mb_substr($v, 0, $max);
}

/** Icono: vacío (automático), uno de los internos o un archivo existente en web/icons */
function valid_icon($v): ?string
{
    if (!is_string($v) || trim($v) === '')
        return null;
    $v = trim($v);
    if (in_array($v, BUILTIN_ICONS, true))
        return $v;
    if (preg_match('/^[\w.\-]{1,60}\.(png|jpe?g|svg|webp|gif)$/i', $v) && is_file(ICON_DIR . '/' . $v))
        return $v;
    out(['error' => 'Icono no válido'], 400);
}

/** Conexión manual: '' (automática), 'sw3' o 'h12'. Verifica que exista y que no cree ciclos. */
function valid_link($v, string $self): ?string
{
    if (!is_string($v) || trim($v) === '')
        return null;
    $v = trim($v);
    if (!preg_match('/^(sw|h)(\d+)$/', $v, $m))
        out(['error' => 'Destino de conexión inválido'], 400);
    if ($v === $self)
        out(['error' => 'Un equipo no puede conectarse a sí mismo'], 400);
    $ok = $m[1] === 'sw'
        ? Db::val("SELECT id FROM switches WHERE id=?", [(int) $m[2]])
        : Db::val("SELECT id FROM hosts WHERE id=?", [(int) $m[2]]);
    if (!$ok)
        out(['error' => 'El destino de la conexión no existe'], 400);

    $cur = $v;                                   // seguir la cadena de conexiones manuales hacia arriba
    for ($i = 0; $i < 25; $i++) {
        preg_match('/^(sw|h)(\d+)$/', $cur, $mm);
        $next = Db::val($mm[1] === 'sw' ? "SELECT link_to FROM switches WHERE id=?" : "SELECT link_to FROM hosts WHERE id=?", [(int) $mm[2]]);
        if (!$next)
            break;
        if ($next === $self)
            out(['error' => 'Esa conexión crearía un ciclo'], 400);
        $cur = (string) $next;
    }
    return $v;
}

/**
 * Nodos: dispositivos (router/switch) y equipos. Cada equipo tiene UN padre, elegido por prioridad:
 *   1. conexión manual
 *   2. asociación WiFi reportada por el AP
 *   3. puerto del switch donde se ve su MAC (si en ese puerto hay un Access Point/Switch, cuelga de él)
 *   4. puerto deducido del AP según sus clientes WiFi
 *   5. interfaz del router donde aparece en su tabla ARP
 *   6. si nada de lo anterior, cuelga del router con línea punteada (sin puerto detectado)
 */
function build_graph(): array
{
    $subnets = Db::all("SELECT id, name, cidr FROM subnets WHERE enabled=1");
    $devs = Db::all("SELECT id, name, ip, sysname, role, icon, link_to, link_port FROM switches WHERE enabled=1 ORDER BY id");
    $hosts = Db::all("SELECT id, subnet_id, ip, mac, hostname, label, kind, icon, status, link_to, link_port FROM hosts");
    $macs = Db::all("SELECT switch_id, mac, if_index, port_name FROM mac_table");
    $links = Db::all("SELECT switch_id, if_index, port_name, remote_name, remote_port FROM links");
    $ifaces = Db::all("SELECT switch_id, if_index, name, mac FROM ifaces");
    $arps = Db::all("SELECT switch_id, ip, port_name FROM arp");
    $ownIp = device_ip_map();

    // Access Points consultados por WiFi (config.php) y las MAC que tienen asociadas
    global $CFG;
    $apIps = [];
    foreach ($CFG['wifi_aps'] ?? [] as $ap) {
        if (!empty($ap['ip']))
            $apIps[(string) $ap['ip']] = true;
    }
    $wifiRows = Db::all(
        "SELECT ap_ip, mac, last_seen FROM wifi_clients WHERE last_seen >= ?",
        [date('Y-m-d H:i:s', time() - 7 * 86400)]
    );
    foreach ($wifiRows as $w) {
        if (!empty($w['ap_ip']))
            $apIps[(string) $w['ap_ip']] = true;
    }

    $nodes = [];
    $edges = [];
    $nodeIds = [];
    $roleOf = [];
    $firstRouter = null;

    foreach ($devs as $d) {
        $id = 'sw' . $d['id'];
        $nodeIds[$id] = true;
        $roleOf[(int) $d['id']] = $d['role'];
        if ($d['role'] === 'router' && $firstRouter === null)
            $firstRouter = (int) $d['id'];
        $subId = subnet_id_for_ip((string) $d['ip'], $subnets);
        $nodeData = [
            'id' => $id,
            'did' => (int) $d['id'],
            'label' => $d['name'],
            'sub' => $d['ip'],
            'type' => $d['role'],
            'icon' => $d['icon'],
        ];
        if ($subId !== null) {
            $nodeData['net'] = 'net' . $subId;
        }
        $nodes[] = ['data' => $nodeData];
    }

    // MAC de las interfaces de los dispositivos (normalizadas): los "hosts" con esa MAC son el propio dispositivo
    $ifMac = [];
    foreach ($ifaces as $i) {
        $m = strtoupper(trim((string) ($i['mac'] ?? '')));
        if ($m !== '')
            $ifMac[$m] = true;
    }

    $vis = [];
    foreach ($hosts as $h) {
        $mac = strtoupper(trim((string) ($h['mac'] ?? '')));
        if (isset($ownIp[$h['ip']]) || ($mac !== '' && isset($ifMac[$mac])))
            continue;
        $vis[(int) $h['id']] = $h;
        $nodeIds['h' . $h['id']] = true;
        $nodes[] = [
            'data' => [
                'id' => 'h' . $h['id'],
                'hid' => (int) $h['id'],
                'net' => 'net' . $h['subnet_id'],
                'label' => $h['label'] ?: ($h['hostname'] ?: $h['ip']),
                'sub' => $h['ip'],
                'type' => 'host',
                'status' => $h['status'],
                'kind' => $h['kind'] ?: (isset($apIps[$h['ip']]) ? 'Access Point' : null),
                'icon' => $h['icon'],
            ]
        ];
    }

    // ---- puertos del switch: uplinks (con vecino LLDP) y MAC -> puerto (preferir puertos "de acceso") ----
    $uplink = [];
    foreach ($links as $l)
        $uplink[$l['switch_id'] . ':' . $l['if_index']] = true;
    $portCount = [];
    $current = [];
    foreach ($macs as $m) {
        $k = $m['switch_id'] . ':' . $m['if_index'];
        $portCount[$k] = ($portCount[$k] ?? 0) + 1;
        $mac = strtoupper(trim((string) ($m['mac'] ?? '')));
        if ($mac !== '')
            $current[$mac] = true;
    }

    // MAC que el switch ya olvidó: se usa el último puerto conocido (hasta 7 días)
    $cand = $macs;
    foreach (Db::all(
        "SELECT switch_id, mac, if_index, port_name FROM mac_memory WHERE last_seen >= ?",
        [date('Y-m-d H:i:s', time() - 7 * 86400)]
    ) as $m) {
        $mac = strtoupper(trim((string) ($m['mac'] ?? '')));
        if ($mac === '' || isset($current[$mac]))
            continue;
        $m['_mem'] = true;
        $cand[] = $m;
    }

    $macPort = [];
    foreach ($cand as $m) {
        $mac = strtoupper(trim((string) ($m['mac'] ?? '')));
        if ($mac === '')
            continue;
        $k = $m['switch_id'] . ':' . $m['if_index'];
        if (isset($uplink[$k]))
            continue;
        $c = $portCount[$k] ?? 1;
        if (!isset($macPort[$mac]) || $c < $macPort[$mac]['_c']) {
            $m['_c'] = $c;
            $macPort[$mac] = $m;
        }
    }

    // Equipos "puente" (Access Point / Switch): los demás equipos vistos en su mismo puerto cuelgan de ellos
    $isBridge = fn(array $h): bool => isset($apIps[$h['ip']]) || in_array(strtolower((string) $h['kind']), ['access point', 'switch'], true)
        || in_array($h['icon'], ['ap', 'switch'], true);
    $bridgeAt = [];
    foreach ($vis as $hid => $h) {
        $mac = strtoupper(trim((string) ($h['mac'] ?? '')));
        if ($mac === '' || !isset($macPort[$mac]) || !$isBridge($h))
            continue;
        $m = $macPort[$mac];
        $k = $m['switch_id'] . ':' . $m['if_index'];
        if (!isset($bridgeAt[$k]) || $hid < $bridgeAt[$k])
            $bridgeAt[$k] = $hid;
    }

    $arpRouter = [];
    foreach ($arps as $a) {
        if (($roleOf[(int) $a['switch_id']] ?? '') === 'router' && !isset($arpRouter[$a['ip']])) {
            $arpRouter[$a['ip']] = [(int) $a['switch_id'], $a['port_name']];
        }
    }

    // ---- WiFi: MAC -> AP (la lista que informa el propio AP manda sobre lo que se vea en el switch) ----
    $apNode = [];
    foreach ($devs as $d) {
        if (isset($apIps[$d['ip']]))
            $apNode[$d['ip']] = 'sw' . $d['id'];
    }
    foreach ($vis as $hid => $h) {
        if (isset($apIps[$h['ip']]))
            $apNode[$h['ip']] = 'h' . $hid;
    }

    $wifi = [];
    $wifiMacs = [];
    $nowTs = time();
    foreach ($wifiRows as $w) {
        $mac = strtoupper(trim((string) ($w['mac'] ?? '')));
        if ($mac === '')
            continue;
        $ts = strtotime((string) ($w['last_seen'] ?? ''));
        $age = $ts ? max(0, $nowTs - $ts) : 999999;
        if (!isset($wifi[$mac]) || $age < $wifi[$mac]['age']) {
            $wifi[$mac] = ['ap' => (string) $w['ap_ip'], 'age' => $age];
        }
        $wifiMacs[(string) $w['ap_ip']][] = $mac;
    }

    $wifiParent = function (array $h, int $hid) use ($wifi, $apNode, $current): ?array {
        $mac = strtoupper(trim((string) ($h['mac'] ?? '')));
        if ($mac === '' || !isset($wifi[$mac]))
            return null;
        $w = $wifi[$mac];
        $apTarget = $apNode[$w['ap']] ?? null;
        if ($apTarget === null || $apTarget === ('h' . $hid))
            return null;
        if ($w['age'] <= 1800)
            return [$apTarget, '', 'wifi'];               // asociado ahora
        return isset($current[$mac]) ? null : [$apTarget, '', 'recent']; // estuvo en este AP y no aparece en otro lado
    };

    // Puerto del switch del AP deducido por donde se ven sus clientes WiFi (si su propia MAC no aparece)
    $inferAp = function (array $h) use ($wifiMacs, $macPort): ?array {
        $votes = [];
        foreach ($wifiMacs[$h['ip']] ?? [] as $mac) {
            $m = $macPort[$mac] ?? null;
            if (!$m || !empty($m['_mem']))
                continue;
            $k = $m['switch_id'] . ':' . $m['if_index'];
            $votes[$k] ??= ['n' => 0, 'm' => $m];
            $votes[$k]['n']++;
        }
        if (!$votes)
            return null;
        uasort($votes, fn($a, $b) => $b['n'] <=> $a['n']);
        $best = reset($votes)['m'];
        return ['sw' . $best['switch_id'], $best['port_name'], 'inferred'];
    };

    foreach ($vis as $hid => $h) {
        $self = 'h' . $hid;
        $mac = strtoupper(trim((string) ($h['mac'] ?? '')));
        $p = null;
        $lt = (string) $h['link_to'];
        if ($lt !== '' && $lt !== $self && isset($nodeIds[$lt])) {
            $p = [$lt, (string) $h['link_port'], 'manual'];
        } elseif (($wp = $wifiParent($h, $hid)) !== null) {
            $p = $wp;
        } elseif ($mac !== '' && isset($macPort[$mac])) {
            $m = $macPort[$mac];
            $br = $bridgeAt[$m['switch_id'] . ':' . $m['if_index']] ?? null;
            $how = empty($m['_mem']) ? 'access' : 'recent';          // 'recent' = último puerto conocido
            $p = ($br !== null && $br !== $hid) ? ['h' . $br, '', $how] : ['sw' . $m['switch_id'], $m['port_name'], $how];
        } elseif (isset($apIps[$h['ip']]) && ($ia = $inferAp($h)) !== null) {
            $p = $ia;
        } elseif (isset($arpRouter[$h['ip']])) {
            $p = ['sw' . $arpRouter[$h['ip']][0], $arpRouter[$h['ip']][1], 'arp'];
        } elseif ($firstRouter !== null) {
            $p = ['sw' . $firstRouter, '', 'l3'];
        }
        if ($p)
            $edges[] = ['data' => ['id' => 'e-' . $self, 'source' => $p[0], 'target' => $self, 'label' => $p[1], 'via' => $p[2]]];
    }

    // ---- enlaces entre dispositivos ----
    $manual = [];
    $manualPort = [];
    foreach ($devs as $d) {
        $lt = (string) $d['link_to'];
        if ($lt !== '' && $lt !== 'sw' . $d['id'] && isset($nodeIds[$lt])) {
            $manual[(int) $d['id']] = $lt;
            $manualPort[(int) $d['id']] = (string) $d['link_port'];
        }
    }
    $seen = [];
    $connected = [];
    $addDev = function (int $a, int $b, string $label, string $via) use (&$edges, &$seen, &$connected, $roleOf): void {
        $key = min($a, $b) . '-' . max($a, $b);
        if (isset($seen[$key]))
            return;
        $seen[$key] = true;
        // el router queda arriba; entre dos switches, el de menor id
        if (($roleOf[$b] ?? '') === 'router' && ($roleOf[$a] ?? '') !== 'router')
            [$a, $b] = [$b, $a];
        elseif (($roleOf[$a] ?? '') === ($roleOf[$b] ?? '') && $a > $b)
            [$a, $b] = [$b, $a];
        $connected[$a] = $connected[$b] = true;
        $edges[] = ['data' => ['id' => "e-sw$a-sw$b", 'source' => "sw$a", 'target' => "sw$b", 'label' => $label, 'via' => $via]];
    };

    foreach ($manual as $did => $lt) {                      // 1) manuales
        $edges[] = [
            'data' => [
                'id' => "e-sw$did",
                'source' => $lt,
                'target' => "sw$did",
                'label' => $manualPort[$did],
                'via' => 'manual'
            ]
        ];
        $connected[$did] = true;
        if (str_starts_with($lt, 'sw'))
            $seen[min($did, (int) substr($lt, 2)) . '-' . max($did, (int) substr($lt, 2))] = true;
    }

    $byName = [];
    foreach ($devs as $d) {
        $byName[strtolower($d['name'])] = (int) $d['id'];
        if ($d['sysname'])
            $byName[strtolower($d['sysname'])] = (int) $d['id'];
    }
    foreach ($links as $l) {                                // 2) LLDP
        $other = $l['remote_name'] ? ($byName[strtolower($l['remote_name'])] ?? null) : null;
        $me = (int) $l['switch_id'];
        if (!$other || $other === $me || isset($manual[$me]) || isset($manual[$other]))
            continue;
        $addDev($me, $other, $l['port_name'] . ' ↔ ' . ($l['remote_port'] ?? ''), 'trunk');
    }

    $macRows = [];                                          // 3) MAC del router vista en un switch
    foreach ($macs as $m) {
        $mac = strtoupper(trim((string) ($m['mac'] ?? '')));
        if ($mac !== '')
            $macRows[$mac][] = $m;
    }
    foreach ($ifaces as $i) {
        $rid = (int) $i['switch_id'];
        if (($roleOf[$rid] ?? '') !== 'router')
            continue;
        $mac = strtoupper(trim((string) ($i['mac'] ?? '')));
        if ($mac === '')
            continue;
        foreach ($macRows[$mac] ?? [] as $m) {
            $sid = (int) $m['switch_id'];
            if ($sid === $rid || isset($manual[$sid]) || isset($manual[$rid]))
                continue;
            $addDev($rid, $sid, $i['name'] . ' ↔ ' . $m['port_name'], 'trunk');
        }
    }

    if ($firstRouter !== null) {                            // 4) dispositivos sin enlace: cuelgan del router
        foreach ($devs as $d) {
            $did = (int) $d['id'];
            if ($did === $firstRouter || isset($connected[$did]))
                continue;
            $edges[] = ['data' => ['id' => "e-sw$did", 'source' => 'sw' . $firstRouter, 'target' => "sw$did", 'label' => '', 'via' => 'l3']];
        }
    }

    return ['nodes' => $nodes, 'edges' => $edges, 'subnets' => $subnets];
}