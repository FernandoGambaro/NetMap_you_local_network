<?php
declare(strict_types=1);

$configFile = __DIR__ . '/../config.php';
if (!is_file($configFile)) {
    fwrite(STDERR, "Falta config.php (copiar config.sample.php)\n");
    http_response_code(500);
    exit(1);
}
$CFG = require $configFile;
date_default_timezone_set($CFG['timezone'] ?? 'UTC');

// La conexión a MySQL la resuelve App\Consultas leyendo el .env (ver .env.example)
require_once __DIR__ . '/Db.php';

/** Ejecuta un comando SIN shell (los argumentos no se interpretan). */
function run_cmd(array $cmd, int $timeout = 900): array
{
    // Aviso claro si el programa no existe (evita el warning críptico de posix_spawn)
    if (str_contains($cmd[0], '/') && !is_executable($cmd[0])) {
        return ['', "no existe o no es ejecutable: {$cmd[0]} (instala el paquete o corrige la ruta en config.php; usa 'which nombre')", 127];
    }
    $desc = [1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
    $proc = @proc_open($cmd, $desc, $pipes);
    if (!is_resource($proc)) return ['', 'no se pudo ejecutar ' . $cmd[0], -1];
    stream_set_blocking($pipes[1], false);
    stream_set_blocking($pipes[2], false);
    $out = $err = '';
    $start = time();
    while (true) {
        $out .= stream_get_contents($pipes[1]);
        $err .= stream_get_contents($pipes[2]);
        $st = proc_get_status($proc);
        if (!$st['running']) break;
        if (time() - $start > $timeout) {
            proc_terminate($proc, 9);
            $err .= "\n[timeout]";
            break;
        }
        usleep(100000);
    }
    $out .= stream_get_contents($pipes[1]);
    $err .= stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $code = proc_close($proc);
    return [$out, trim($err), $code];
}

/**
 * Normaliza una MAC a AA:BB:CC:DD:EE:FF (o null).
 * Acepta "0:1a:2b:3c:4d:5e" (net-snmp no rellena con ceros), "00-1A-..." y "001A2B3C4D5E".
 * Con $strict solo acepta formas con separadores o 12 hex exactos (útil para texto libre).
 */
function norm_mac(?string $v, bool $strict = false): ?string
{
    if ($v === null) return null;
    $v = trim($v);
    if (preg_match('/^[0-9A-Fa-f]{1,2}([:\- ][0-9A-Fa-f]{1,2}){5}$/', $v)) {
        $parts = preg_split('/[:\- ]/', $v);
        return strtoupper(implode(':', array_map(fn($p) => str_pad($p, 2, '0', STR_PAD_LEFT), $parts)));
    }
    if ($strict && !preg_match('/^[0-9A-Fa-f]{12}$/', $v)) return null;
    $h = strtoupper(preg_replace('/[^0-9A-Fa-f]/', '', $v));
    return strlen($h) === 12 ? implode(':', str_split($h, 2)) : null;
}

function now(): string { return date('Y-m-d H:i:s'); }

function logmsg(string $m): void { echo '[' . date('H:i:s') . "] $m\n"; }
