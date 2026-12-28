<?php
declare(strict_types=1);

use App\Consultas;

require_once __DIR__ . '/consultas.php';

/**
 * Adaptador sobre tu clase App\Consultas (sin modificarla).
 * La conexión sale del .env que ella misma busca (DB_HOST, DB_NAME, DB_CHARSET, DB_USER, DB_PASS).
 * El resto de la aplicación solo usa estos métodos estáticos.
 */
final class Db
{
    private static ?Consultas $raw = null;
    private static array $tables = [];
    private static int $lastId = 0;

    /** Instancia compartida para SQL libre (una sola conexión). */
    private static function raw(): Consultas
    {
        return self::$raw ??= new Consultas();
    }

    /** Instancia reutilizada del constructor de consultas para una tabla. */
    public static function t(string $tabla): Consultas
    {
        return self::$tables[$tabla] ??= new Consultas($tabla);
    }

    /** Consultas::Ejecutar() no lanza excepciones: aquí las convertimos. */
    private static function check(array $r): array
    {
        if (($r['estado'] ?? '') !== 'ok') {
            throw new RuntimeException((string)($r['error'] ?? 'Error de base de datos'));
        }
        if (!empty($r['id'])) self::$lastId = (int)$r['id'];
        return $r;
    }

    private static function run(string $sql, array $p): array
    {
        return self::check(self::raw()->Sql($sql, array_values($p))->Ejecutar());
    }

    public static function all(string $sql, array $p = []): array
    {
        return self::run($sql, $p)['datos'] ?? [];
    }

    public static function one(string $sql, array $p = []): ?array
    {
        return self::all($sql, $p)[0] ?? null;
    }

    public static function val(string $sql, array $p = [])
    {
        $row = self::one($sql, $p);
        return $row === null ? null : reset($row);
    }

    /** INSERT/UPDATE/DELETE; devuelve filas afectadas */
    public static function exec(string $sql, array $p = []): int
    {
        return (int)self::run($sql, $p)['numfilas'];
    }

    public static function lastId(): int { return self::$lastId; }

    /** INSERT de una fila con tu Consultas::Insert. $data = ['columna' => valor] */
    public static function insert(string $tabla, array $data): int
    {
        $r = self::check(self::t($tabla)->Insert(array_keys($data), array_values($data))->Ejecutar());
        return (int)$r['id'];
    }

    /** Varias filas con tu Consultas::InsertMultiple(..., true) = ON DUPLICATE KEY UPDATE. */
    public static function upsertMany(string $tabla, array $cols, array $rows, int $chunk = 500): void
    {
        foreach (array_chunk($rows, $chunk) as $parte) {
            self::check(self::t($tabla)->InsertMultiple($cols, $parte, true)->Ejecutar());
        }
    }
}
