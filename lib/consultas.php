<?php

namespace App;

use InvalidArgumentException;
use PDO;
use PDOException;

class Consultas
{
    private $db;
    private $tabla = '';
    private $seleccion = '';
    private $where = '';
    private $join = '';
    private $limit = '';
    private $orden = '';
    private $group = '';
    private $params = [];
    private $operacion = '';
    private $sql_preparada = '';
    private $sql_custom = '';
    private $log_actividad = null;
    private $usuario_id = null;  // ID del usuario que opera

    public function __construct($tabla = '')
    {
        if (!empty($tabla)) {
            $this->tabla = preg_replace('/[^A-Za-z0-9_]/', '', $tabla);
        }
        $this->conectar();
    }

    /**
     * Busca la ruta absoluta del archivo .env subiendo niveles desde este archivo
     */
    private function obtenerRutaEnv(): ?string
    {
        $dir = __DIR__;

        // Sube de directorio hasta encontrar el .env o llegar a la raíz del sistema
        while ($dir !== dirname($dir)) {
            if (file_exists($dir . '/.env')) {
                return $dir . '/.env';
            }
            $dir = dirname($dir);
        }

        return null;
    }

    private function conectar()
    {
        $envPath = $this->obtenerRutaEnv();

        if ($envPath && file_exists($envPath)) {
            $lines = file($envPath, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            foreach ($lines as $line) {
                $line = trim($line);
                if (strpos($line, '#') === 0 || !strpos($line, '=')) {
                    continue;
                }
                list($name, $value) = explode('=', $line, 2);
                $_ENV[trim($name)] = trim($value);
            }
        }

        $dsn = "mysql:host={$_ENV['DB_HOST']};dbname={$_ENV['DB_NAME']};charset={$_ENV['DB_CHARSET']}";
        try {
            $this->db = new PDO($dsn, $_ENV['DB_USER'], $_ENV['DB_PASS'], [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,
            ]);
        } catch (PDOException $e) {
            $this->RegistrarError('Error de conexión: ' . $e->getMessage());
            exit('Error interno del servidor.');
        }
    }
    /**
     * Configura la actividad que se va a registrar al ejecutar la consulta.
     */
    public function ConLog($hace, $usuario_id = null)
    {
        $this->log_actividad = $hace;
        $this->usuario_id = $usuario_id;
        return $this;
    }

    /**
     * Método privado para insertar el log
     */
    private function RegistrarLog()
    {
        if (empty($this->log_actividad))
            return;

        $ip = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';

        // Preparar datos para la tabla de logs
        $nombres = ['codusuarios', 'fecha', 'hace', 'ip', 'tabla_afectada'];
        $valores = [
            $this->usuario_id,
            date('Y-m-d H:i:s'),
            $this->log_actividad,
            $ip,
            $this->tabla  // Sabemos en qué tabla se operó
        ];

        // Usamos una nueva instancia para no ensuciar la consulta actual
        $logObj = new self('logs');
        $logObj->Insert($nombres, $valores)->EjecutarRapido();
    }

    /**
     * Registra una actividad directamente sin necesidad de una operación previa.
     * Útil para Login, acceso a secciones, reportes, etc.
     * * @param string $hace Descripción de la acción.
     * @param mixed $usuario_id ID del usuario.
     * @param array $contexto Datos adicionales [columna => valor]
     */
    public function RegistrarActividadDirecta($hace, $usuario_id, array $contexto = [])
    {
        $ip = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';

        // Columnas base
        $nombres = ['codusuarios', 'fecha', 'hace', 'ip', 'tabla_afectada'];
        $valores = [
            $usuario_id,
            date('Y-m-d H:i:s'),
            $hace,
            $ip,
            $this->tabla ?: 'SISTEMA'  // Si no hay tabla definida, es una acción general
        ];

        // Si pasas contexto (como oidpaciente, oidestudio), lo agregamos dinámicamente
        foreach ($contexto as $columna => $valor) {
            $nombres[] = preg_replace('/[^A-Za-z0-9_]/', '', $columna);
            $valores[] = $valor;
        }

        $logObj = new self('logs');
        $columnasStr = '`' . implode('`, `', $nombres) . '`';
        $placeholders = implode(', ', array_fill(0, count($valores), '?'));

        $logObj->sql_preparada = "INSERT INTO `logs` ($columnasStr) VALUES ($placeholders)";
        $logObj->params = $valores;
        return $logObj->EjecutarRapido();
    }

    /**
     * Un método de ejecución simplificado para logs internos
     * para evitar bucles infinitos de logging.
     */
    private function EjecutarRapido()
    {
        $stmt = $this->db->prepare($this->sql_preparada);
        $stmt->execute($this->params);
    }

    // --- MÉTODOS DE ESCRITURA ---

    public function Insert($nombres, $valores)
    {
        $this->operacion = 'INSERT';
        $columns = implode('`, `', array_map(fn($n) => preg_replace('/[^A-Za-z0-9_]/', '', $n), $nombres));
        $placeholders = implode(', ', array_fill(0, count($nombres), '?'));
        $this->sql_preparada = "INSERT INTO `{$this->tabla}` (`$columns`) VALUES ($placeholders)";
        $this->params = array_values($valores);
        return $this;
    }

    /**
     * Inserta múltiples filas en una sola consulta.
     * @param array $nombres Nombres de las columnas.
     * @param array $filas Datos a insertar.
     * @param mixed $onDuplicate Puede ser bool (true para auto), array de columnas o null.
     */
    public function InsertMultiple(array $nombres, array $filas, $onDuplicate = null)
    {
        $this->operacion = 'INSERT_MULTIPLE';
        $colCount = count($nombres);

        if ($colCount === 0 || empty($filas)) {
            throw new InvalidArgumentException('InsertMultiple: Nombres y filas son requeridos.');
        }

        $nombresLimpios = array_map(fn($n) => preg_replace('/[^A-Za-z0-9_]/', '', $n), $nombres);
        $filasNorm = [];
        $paramsPlanos = [];

        foreach ($filas as $i => $fila) {
            $filasNorm[] = '(' . implode(', ', array_fill(0, $colCount, '?')) . ')';
            foreach ($fila as $v)
                $paramsPlanos[] = $v;
        }

        $columns = '`' . implode('`, `', $nombresLimpios) . '`';
        $valuesSql = implode(', ', $filasNorm);

        $duplicateClause = '';
        if ($onDuplicate !== null) {
            $updateFragments = [];
            // Quitamos str_starts_with para evitar falsos positivos como "codusuarios"
            $keysToSkip = ['id', 'cod', 'codigo', 'uid', 'guid', 'uuid_publico'];

            if ($onDuplicate === true) {
                foreach ($nombresLimpios as $col) {
                    $lower = strtolower($col);
                    // Solo saltamos si es una coincidencia exacta de la clave primaria
                    if (!in_array($lower, $keysToSkip)) {
                        $updateFragments[] = "`{$col}` = VALUES(`{$col}`)";
                    }
                }
            } elseif (is_array($onDuplicate)) {
                $isAssocRules = array_keys($onDuplicate) !== range(0, count($onDuplicate) - 1);
                foreach ($onDuplicate as $key => $val) {
                    $col = $isAssocRules ? $key : $val;
                    $expr = $isAssocRules ? $val : "VALUES(`$col`)";
                    $updateFragments[] = '`' . preg_replace('/[^A-Za-z0-9_]/', '', $col) . "` = $expr";
                }
            }

            if (!empty($updateFragments)) {
                $duplicateClause = ' ON DUPLICATE KEY UPDATE ' . implode(', ', $updateFragments);
            }
        }

        $this->sql_preparada = "INSERT INTO `{$this->tabla}` ({$columns}) VALUES {$valuesSql}{$duplicateClause}";
        $this->params = $paramsPlanos;
        return $this;
    }

    public function Update(array $nombres, array $valores)
    {
        $this->operacion = 'UPDATE';
        $sets = [];
        foreach ($nombres as $i => $col) {
            $colLimpia = preg_replace('/[^A-Za-z0-9_]/', '', $col);
            $pName = 'u' . $i;
            $sets[] = "`{$colLimpia}` = :{$pName}";
            $this->params[$pName] = $valores[$i];
        }
        $this->sql_preparada = "UPDATE `{$this->tabla}` SET " . implode(', ', $sets);
        return $this;
    }

    /**
     * Actualiza múltiples columnas para los registros que cumplan el WHERE.
     * * @param array $nombres Lista de columnas a actualizar ['estado', 'puntos']
     * @param array $valores Lista de nuevos valores ['inactivo', 0]
     * @return $this
     */
    public function UpdateMultiple(array $nombres, array $valores)
    {
        $this->operacion = 'UPDATE';

        if (count($nombres) !== count($valores)) {
            throw new InvalidArgumentException('UpdateMultiple: El número de columnas no coincide con el de valores.');
        }

        $sets = [];
        foreach ($nombres as $i => $col) {
            // Limpiamos el nombre de la columna por seguridad
            $colLimpia = preg_replace('/[^A-Za-z0-9_]/', '', $col);

            // Creamos un placeholder único para la parte del SET (ej: :u0, :u1...)
            $pName = 'u' . count($this->params);
            $sets[] = "`{$colLimpia}` = :{$pName}";

            // Almacenamos el valor en el array de parámetros
            $this->params[$pName] = $valores[$i];
        }

        // Construimos la base de la sentencia UPDATE
        $this->sql_preparada = "UPDATE `{$this->tabla}` SET " . implode(', ', $sets);

        return $this;
    }

    public function Delete()
    {
        $this->operacion = 'DELETE';
        $this->sql_preparada = "DELETE FROM `{$this->tabla}`";
        return $this;
    }

    // --- MÉTODOS DE FILTRADO ---

    public function Select($campos = '*')
    {
        $this->operacion = 'SELECT';
        $this->seleccion = "SELECT $campos FROM `{$this->tabla}`";
        return $this;
    }

    public function WhereIn(string $attr, array $valores, string $con = 'AND', string $parentesis = '', string $tabla = '')
    {
        return $this->procesarWhereIn($attr, $valores, $con, $parentesis, $tabla, 'IN');
    }

    public function WhereNotIn(string $attr, array $valores, string $con = 'AND', string $parentesis = '', string $tabla = '')
    {
        return $this->procesarWhereIn($attr, $valores, $con, $parentesis, $tabla, 'NOT IN');
    }

    /**
     * Permite filtrar utilizando FIND_IN_SET sobre columnas que contienen 
     * listas separadas por delimitadores (ej. "1-3" o "1,3").
     *
     * @param string $attr Columna donde buscar (ej: 'sector')
     * @param string|array $valores Valor(es) a buscar (ej: '1' o ['1', '3'])
     * @param string $delimitador Delimitador en la BD (por defecto '-')
     * @param string $con Conector lógico ('AND' o 'OR')
     * @param string $tabla Tabla opcional
     * @return $this
     */
    public function WhereFindInSet(string $attr, $valores, string $delimitador = '-', string $con = 'AND', string $tabla = '')
    {
        $con = empty($this->where) ? ' WHERE ' : ' ' . strtoupper(trim($con)) . ' ';
        $columna = ($tabla !== '')
            ? '`' . preg_replace('/[^A-Za-z0-9_]/', '', $tabla) . '`.`' . preg_replace('/[^A-Za-z0-9_]/', '', $attr) . '`'
            : $this->escaparCampo($attr);

        $valores = is_array($valores) ? $valores : [$valores];

        // Convertimos la columna de "1-3" a "1,3" si el delimitador no es coma
        $exprColumna = ($delimitador !== ',')
            ? "REPLACE({$columna}, '{$delimitador}', ',')"
            : $columna;

        $conditions = [];
        foreach ($valores as $val) {
            $pName = 'fset' . count($this->params);
            $this->params[$pName] = $val;
            $conditions[] = "FIND_IN_SET(:{$pName}, {$exprColumna}) > 0";
        }

        $this->where .= $con . '(' . implode(' OR ', $conditions) . ')';

        return $this;
    }

    /**
     * Motor interno para procesar cláusulas de conjunto (IN / NOT IN)
     */
    private function procesarWhereIn($attr, array $valores, $con, $parentesis, $tabla, $operador)
    {
        if (empty($valores))
            return $this;

        $conector = empty($this->where) ? ' WHERE ' : ' ' . strtoupper(trim($con)) . ' ';

        // Limpieza de columna
        $columna = ($tabla !== '')
            ? '`' . preg_replace('/[^A-Za-z0-9_]/', '', $tabla) . '`.`' . preg_replace('/[^A-Za-z0-9_]/', '', $attr) . '`'
            : $this->escaparCampo($attr);

        // Paréntesis de apertura
        $open = (strpos($parentesis, '(') !== false) ? '(' : '';
        $close = (strpos($parentesis, ')') !== false) ? ')' : '';

        // Creamos placeholders posicionales (?) para los valores
        $placeholders = implode(', ', array_fill(0, count($valores), '?'));

        $this->where .= "{$conector}{$open}{$columna} {$operador} ({$placeholders}){$close}";

        // Agregamos los valores al array global de parámetros
        foreach ($valores as $v) {
            $this->params[] = $v;
        }

        return $this;
    }

    public function Where($attr, $valor, $sim = '=', $con = 'AND', $parentesis = '', $tabla = '')
    {
        $con = empty($con) ? 'AND' : strtoupper(trim($con));
        $sim = empty($sim) ? '=' : strtoupper(trim($sim));
        $prefix = empty($this->where) ? ' WHERE ' : " {$con} ";

        $columna = ($tabla !== '') ? '`' . preg_replace('/[^A-Za-z0-9_]/', '', $tabla) . '`.`' . preg_replace('/[^A-Za-z0-9_]/', '', $attr) . '`' : $this->escaparCampo($attr);

        if (strpos($sim, 'NULL') !== false) {
            $clausula = "{$columna} {$sim}";
        } else {
            $pName = 'p' . count($this->params);
            $this->params[$pName] = ($sim === 'LIKE') ? "%{$valor}%" : $valor;
            $clausula = "{$columna} {$sim} :{$pName}";
        }

        if ($parentesis === '(')
            $this->where .= "{$prefix}( {$clausula}";
        elseif ($parentesis === ')')
            $this->where .= "{$prefix}{$clausula} )";
        else
            $this->where .= "{$prefix}{$clausula}";

        return $this;
    }

    public function Join($attr1, $tabla1, $tipo, $tabla2, $attr2)
    {
        $this->join .= ' ' . strtoupper($tipo) . " JOIN `{$tabla2}` ON `{$tabla1}`.`{$attr1}` = `{$tabla2}`.`{$attr2}`";
        return $this;
    }

    public function Group(string $attr)
    {
        // Solo tiene sentido si hay una selección iniciada
        if (!empty($this->operacion)) {
            $columna = $this->escaparCampo($attr);
            if (!empty($this->group)) {
                $this->group .= ", {$columna}";
            } else {
                $this->group = " GROUP BY {$columna}";
            }
            return $this;
        }
        return $this;
    }

    public function Orden($attr, $orden = 'ASC')
    {
        $orden = strtoupper($orden) === 'DESC' ? 'DESC' : 'ASC';
        $columna = $this->escaparCampo($attr);
        $this->orden = empty($this->orden) ? " ORDER BY {$columna} {$orden}" : $this->orden . ", {$columna} {$orden}";
        return $this;
    }

    public function Limit($inicio, $cantidad = null)
    {
        $start = (int) $inicio;
        $this->limit = ($cantidad !== null) ? " LIMIT {$start}, " . (int) $cantidad : " LIMIT {$start}";
        return $this;
    }

    public function Sql($sql, $params = [])
    {
        $this->Limpiar();
        $this->operacion = 'SQL_CUSTOM';
        $this->sql_custom = $sql;
        $this->params = $params;
        return $this;
    }

    // --- EJECUCIÓN Y UTILIDADES ---

    public function Ejecutar()
    {
        $sqlConValores = '';
        try {
            if ($this->operacion === 'SQL_CUSTOM') {
                $this->sql_preparada = $this->sql_custom . $this->limit;
            } elseif ($this->operacion === 'SELECT') {
                $this->seleccion = str_ireplace('SELECT', 'SELECT SQL_CALC_FOUND_ROWS', $this->seleccion);
                $this->sql_preparada = $this->seleccion . $this->join . $this->where . $this->group . $this->orden . $this->limit;
            } elseif (in_array($this->operacion, ['UPDATE', 'DELETE'])) {
                if (empty($this->where))
                    throw new PDOException("Operación {$this->operacion} sin WHERE bloqueada.");
                $this->sql_preparada .= $this->where;
            }

            $sqlConValores = $this->obtenerSqlInterpolada($this->sql_preparada, $this->params);
            $stmt = $this->db->prepare($this->sql_preparada);
            $stmt->execute($this->params);

            $esSelect = ($this->operacion === 'SELECT' || (stripos(trim($this->sql_preparada), 'SELECT') === 0));
            $datos = $esSelect ? $stmt->fetchAll() : [];
            $numfilasResult = $esSelect ? (int) $this->db->query('SELECT FOUND_ROWS()')->fetchColumn() : $stmt->rowCount();

            // --- NUEVA LÓGICA DE LOG AUTOMÁTICO ---
            if ($this->log_actividad !== null && $this->operacion !== 'SELECT') {
                $this->RegistrarLog();
            }

            $res = $this->GetMensaje('todas', 'ok', 'Exito', $sqlConValores, $datos, $numfilasResult, $this->db->lastInsertId(), null);
            $this->Limpiar();
            return $res;
        } catch (PDOException $e) {
            $this->RegistrarError($e->getMessage(), $sqlConValores);

            if ($this->log_actividad) {
                $descripcionError = 'FALLO: ' . $this->log_actividad . ' (' . $e->getMessage() . ')';
                $this->RegistrarActividadDirecta($descripcionError, $this->usuario_id);
            }

            $this->Limpiar();
            return $this->GetMensaje('todas', 'error', 'Error', $sqlConValores, null, null, null, $e->getMessage());
        }
    }

    private function escaparCampo($campo)
    {
        $campo = preg_replace('/[^A-Za-z0-9_.*]/', '', $campo);
        if (strpos($campo, '.') !== false) {
            $partes = explode('.', $campo);
            return "`{$partes[0]}`.`{$partes[1]}`";
        }
        return ($campo === '*') ? '*' : "`{$campo}`";
    }

    private function obtenerSqlInterpolada($sql, $params)
    {
        if (empty($params))
            return $sql;
        foreach ($params as $key => $value) {
            if (is_string($value))
                $val = "'" . addslashes($value) . "'";
            elseif (is_null($value))
                $val = 'NULL';
            elseif (is_bool($value))
                $val = $value ? '1' : '0';
            elseif (is_array($value))
                $val = "'" . addslashes(json_encode($value, JSON_UNESCAPED_UNICODE)) . "'";
            else
                $val = (string) $value;

            if (is_numeric($key)) {
                $sql = preg_replace_callback('/\?/', fn() => $val, $sql, 1);
            } else {
                $sql = preg_replace_callback('/:' . preg_quote($key, '/') . '\b/', fn() => $val, $sql);
            }
        }
        return $sql;
    }

    private function GetMensaje($desde, $estado, $mensaje, $consulta, $datos, $numfilas, $id, $fallo)
    {
        return ['desde' => $desde, 'estado' => $estado, 'mensaje' => $mensaje, 'datos' => $datos, 'numfilas' => $numfilas, 'consulta' => $consulta, 'id' => $id, 'error' => $fallo];
    }

    private function RegistrarError($mensaje, $sql = '')
    {
        $fecha = date('Y-m-d H:i:s');
        $log = "[$fecha] [ERROR]: $mensaje" . ($sql ? " | SQL: $sql" : '') . PHP_EOL;
        @file_put_contents($_SERVER['DOCUMENT_ROOT'] . '/tmp/debug_errors.log', $log, FILE_APPEND);
    }

    public function Limpiar()
    {
        $this->seleccion = $this->where = $this->join = $this->limit = $this->orden = $this->group = $this->operacion = $this->sql_preparada = $this->sql_custom = '';
        $this->params = [];
    }
}
