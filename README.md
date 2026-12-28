# LocalNetMap (prototipo)

Descubre los equipos de tus subredes con **nmap**, lee la tabla de MACs y los vecinos LLDP de tu switch por **SNMP**, consulta clientes Wi-Fi en el Access Point **TP-Link**, guarda todo en **MySQL** y lo muestra como mapa interactivo servido por **Apache + PHP**.

```
cron ─► bin/wifi.php  (TP-Link AP) ─┐
cron ─► bin/scan.php  (nmap)       ─┼─► MySQL ─► web/api.php ─► web/index.html (Cytoscape.js)
cron ─► bin/snmp.php  (SNMP)       ─┘                 ▲
                                                Apache 2.4 + PHP (o proxy nginx)
```

Apache solo sirve `web/`. Los escaneos corren aparte, con cron y un usuario dedicado (`netmap`).

## Requisitos

- Linux (Debian/Ubuntu o Fedora/RHEL), Apache 2.4, **PHP 8.1 o superior** (compatible con 8.5) con las extensiones `pdo_mysql` y `SimpleXML`
- Tu clase `App\Consultas` (ya incluida en `lib/consultas.php`, sin modificar)
- MySQL 5.7+ o MariaDB 10.3+
- `nmap` y `snmp` (provee `snmpbulkwalk`)
- `python3` y `python3-pycryptodome` (para `ap/tplink_wifi.py`)

```bash
# Debian/Ubuntu
sudo apt install apache2 mariadb-server nmap snmp python3-pycryptodome curl

# Fedora/RHEL
sudo dnf install httpd mariadb-server nmap net-snmp-utils python3-pycryptodome curl
```

Comprueba que PHP tiene lo necesario: `php -m | grep -Ei 'pdo_mysql|simplexml'`

## Instalación

### 1. Archivos

```bash
sudo mkdir -p /var/www/netmap /var/log/netmap
sudo cp -r . /var/www/netmap/
sudo useradd --system --no-create-home --shell /usr/sbin/nologin netmap
sudo chown -R netmap:netmap /var/log/netmap
```

### 2. Base de datos

```bash
sudo mysql < /var/www/netmap/sql/schema.sql   # esquema para instalaciones nuevas
sudo mysql -e "CREATE USER 'netmap'@'127.0.0.1' IDENTIFIED BY 'TU_CLAVE';
               GRANT ALL ON netmap.* TO 'netmap'@'127.0.0.1'; FLUSH PRIVILEGES;"
```

Carga tus subredes y tus equipos de red (ajusta valores):

```sql
INSERT INTO subnets (name, cidr) VALUES ('LAN principal','192.168.1.0/24');
INSERT INTO switches (name, ip, community, role) VALUES
  ('OPNsense','192.168.1.1','tu_comunidad_ro','router'),
  ('SW-UBIQUITI','192.168.1.51','tu_comunidad_ro','switch');   -- la tabla guarda switches y routers (columna role)
```

> **Si actualizas una instalación existente**, después de copiar los archivos nuevos ejecuta una vez:
> `sudo -u netmap php /var/www/netmap/bin/migrate.php`. Agrega solo lo que falte (se puede repetir sin riesgo).
> Si la pestaña *Equipos* sale vacía o aparece un aviso naranja arriba, casi siempre es que falta este paso.

### 3. Configuración

Las credenciales de MySQL van en el `.env` que tu clase `Consultas` busca subiendo carpetas desde `lib/`, así que debe quedar en la raíz del proyecto (fuera de `web/`):

```bash
cd /var/www/netmap
sudo cp .env.example .env && sudo nano .env      # DB_HOST, DB_NAME, DB_CHARSET, DB_USER, DB_PASS
sudo chown root:netmap .env && sudo chmod 640 .env
sudo usermod -aG netmap www-data                  # apache en Fedora/RHEL
sudo systemctl restart apache2                    # httpd en Fedora/RHEL

sudo cp config.sample.php config.php              # rutas de nmap/snmp, top_ports, privileged y zona horaria
```

En `config.php` verifica especialmente:

```php
    'nmap' => '/usr/bin/nmap',
    'snmpwalk' => '/usr/bin/snmpbulkwalk',
    'top_ports' => 200,
    'privileged' => true,
    'timezone' => 'America/Montevideo',
    'wifi_aps' => [
        [
            'ip' => '192.168.1.2',
            'script' => '/var/www/netmap/ap/tplink_wifi.py',
            'config' => '/var/www/netmap/ap/config.ini',
        ],
    ],
```

> Tu clase registra errores en `$_SERVER['DOCUMENT_ROOT'] . '/tmp/debug_errors.log'`. Bajo Apache eso es `web/tmp/`, y en CLI es `/tmp/`.
> Crea `web/tmp` escribible por el usuario de Apache; la configuración de Apache de `deploy/` ya bloquea el acceso web a esa carpeta (el log incluye SQL).

### 4. Permisos de nmap sin usar root

```bash
sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip "$(readlink -f /usr/bin/nmap)"
```

(`config.php` ya usa `'privileged' => true` para que nmap aproveche esas capabilities.)

### 5. SNMP en el switch (UniFi US-8-PoE-150W)

En UniFi, SNMP se activa **una sola vez en el controlador** y vale para todos los equipos UniFi:

1. Abre UniFi Network y ve a **Settings → CyberSecure → Traffic Logging**, sección **SNMP** (en versiones anteriores: *Settings → System → Advanced*).
2. Activa **SNMP v1/v2c** y define una *community* (cambia `public`).
3. Aplica los cambios y espera a que el switch se reprovisione.
4. Si hay un firewall entre el servidor y el switch, permite **UDP 161**.

Prueba desde el servidor:

```bash
S=IP_DEL_SWITCH; C=TU_COMUNIDAD
snmpbulkwalk -v2c -c $C -On -Oq $S 1.3.6.1.2.1.1.5                 # nombre del switch
snmpbulkwalk -v2c -c $C -On -Oq $S 1.3.6.1.2.1.31.1.1.1.1 | head   # nombres de puertos
snmpbulkwalk -v2c -c $C -On -Oq $S 1.3.6.1.2.1.17.7.1.2.2.1.2 | head # MAC por puerto (Q-BRIDGE)
snmpbulkwalk -v2c -c $C -On -Oq $S 1.3.6.1.2.1.17.4.3.1.2 | head   # MAC por puerto (BRIDGE)
snmpbulkwalk -v2c -c $C -On -Oq $S 1.0.8802.1.1.2.1.4.1.1.9 | head # vecinos LLDP
```

### 5b. Router (OPNsense)

1. En OPNsense instala el plugin **os-net-snmp** (*System → Firmware → Plugins*) y actívalo en *Services → Net-SNMP* con una *community* de solo lectura.
2. Crea una regla de firewall que permita **UDP 161** desde el servidor de NetMap hacia la interfaz del router.
3. Regístralo como **router**:

```sql
INSERT INTO switches (name, ip, community, role) VALUES ('OPNsense','192.168.1.1','TU_COMUNIDAD','router');
```

Prueba desde el servidor:

```bash
R=IP_DEL_ROUTER; C=TU_COMUNIDAD
snmpbulkwalk -v2c -c $C -On -Oq $R 1.3.6.1.2.1.4.22.1.2 | head   # ARP
snmpbulkwalk -v2c -c $C -On -Oq $R 1.3.6.1.2.1.2.2.1.6  | head   # MAC de interfaces
snmpbulkwalk -v2c -c $C -On -Oq $R 1.3.6.1.2.1.4.20.1.2 | head   # IP propias
```

### 6. Primera ejecución manual

```bash
sudo -u netmap php /var/www/netmap/bin/wifi.php
sudo -u netmap php /var/www/netmap/bin/scan.php discover
sudo -u netmap php /var/www/netmap/bin/snmp.php
sudo -u netmap php /var/www/netmap/bin/scan.php ports      # más lento: escanea top_ports en hosts up
# Opcional con detección de sistema operativo:
# sudo -u netmap php /var/www/netmap/bin/scan.php ports --os
```

### 7. Apache / proxy inverso

```bash
sudo a2enmod ssl headers
sudo cp /var/www/netmap/deploy/netmap.conf /etc/apache2/sites-available/
sudo htpasswd -c /etc/apache2/netmap.htpasswd tuusuario
# editar ServerName y certificados en netmap.conf
sudo a2ensite netmap && sudo systemctl reload apache2
```

Si usas **nginx** como proxy inverso con redirección `301` de HTTP a HTTPS, recuerda usar `https://` (y `-k` si es certificado autofirmado) al probar `web/api.php` con `curl`.

---

## Configurar cron (descubrimiento, Wi-Fi, SNMP y puertos)

### Archivos necesarios para escanear la red

| Archivo | Función | Dependencias |
|---|---|---|
| `bin/scan.php` | Ejecuta `nmap`: modo `discover` (hosts activos + ARP/Wi-Fi) y modo `ports` (servicios TCP `--top-ports`, opcional `--os`) | `lib/bootstrap.php`, `lib/hosts.php`, `lib/Db.php`, `config.php`, `nmap` |
| `bin/wifi.php` | Consulta clientes asociados en cada AP de `wifi_aps`, guarda en `wifi_clients` y mantiene `status='up'` / `last_seen` | `lib/bootstrap.php`, `lib/hosts.php`, `ap/tplink_wifi.py`, `ap/config.ini` |
| `bin/snmp.php` | Lee interfaces, FDB (`mac_table`/`mac_memory`), LLDP (`links`) y ARP (`arp`) | `lib/bootstrap.php`, `lib/hosts.php`, `snmpbulkwalk` |
| `deploy/netmap.cron` | Archivo de tareas programadas que se copia a `/etc/cron.d/netmap` | Usuario `netmap` y `/var/log/netmap` |

### Configuración paso a paso de cron

1. Crea el directorio de logs con permisos para `netmap`:

```bash
sudo mkdir -p /var/log/netmap
sudo chown -R netmap:netmap /var/log/netmap
```

2. Crea o revisa `/etc/cron.d/netmap`:

```cron
# /etc/cron.d/netmap
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# Clientes Wi-Fi del Access Point (cada 5 min)
*/5 * * * * netmap /usr/bin/php /var/www/netmap/bin/wifi.php >> /var/log/netmap/wifi.log 2>&1

# Descubrimiento rápido de hosts activos con nmap (cada 10 min)
*/10 * * * * netmap /usr/bin/php /var/www/netmap/bin/scan.php discover >> /var/log/netmap/discover.log 2>&1

# Sondeo SNMP de switches/routers (cada 10 min, desfasado 2 min)
2-59/10 * * * * netmap /usr/bin/php /var/www/netmap/bin/snmp.php >> /var/log/netmap/snmp.log 2>&1

# Escaneo de puertos/servicios en hosts activos (1 vez al día a las 03:30)
30 3 * * * netmap /usr/bin/php /var/www/netmap/bin/scan.php ports >> /var/log/netmap/ports.log 2>&1
```

3. Ajusta permisos del archivo cron y verifica que `crond`/`cron` esté activo:

```bash
sudo chown root:root /etc/cron.d/netmap
sudo chmod 644 /etc/cron.d/netmap
sudo systemctl status cron 2>/dev/null || sudo systemctl status crond
```

4. Revisa los logs y la tabla `scans` para confirmar que corre bien:

```bash
tail -n 30 /var/log/netmap/discover.log /var/log/netmap/ports.log /var/log/netmap/wifi.log
```

```sql
SELECT id, kind, subnet_id, started_at, finished_at, status, hosts_up, message
FROM scans
ORDER BY id DESC
LIMIT 10;
```

---

## Cómo se arma el mapa

La vista **Jerarquía** dibuja un árbol con el router arriba (cambia a *Por subred* para ver las cajas por red). Cada equipo tiene un solo padre, elegido en este orden:

1. **Conexión manual** que hayas definido (*Conectado a*).
2. **Asociación Wi-Fi** reportada por el AP (`wifi_clients`, línea **punteada verde** si fue visto recientemente).
3. **Puerto del switch** donde se ve su MAC. Si en ese puerto hay un equipo de tipo *Access Point* o *Switch*, los demás equipos vistos en el mismo puerto cuelgan de él.
4. **Puerto deducido del AP** según sus clientes Wi-Fi.
5. **Interfaz del router** donde aparece en su tabla ARP.
6. Si no hay nada de lo anterior, cuelga del router con **línea punteada** (supuesto, sin puerto detectado).

> **Nota sobre enlaces manuales y Wi-Fi:** si un cliente Wi-Fi tiene una conexión manual configurada (*Conectado a*), esta tiene prioridad 1 sobre el enlace Wi-Fi automático. Para verlo con la línea punteada verde, edita el equipo y deja *Conectado a* en `Automático (según lo detectado)`.

El código de `web/api.php` normaliza las MACs en mayúsculas al cruzar `hosts`, `ifaces`, `mac_table`, `mac_memory` y `wifi_clients`.

## Servicios abiertos (puertos) en hosts, routers y switches

- `bin/scan.php ports` escanea **todos los equipos con `status='up'`** en la tabla `hosts` para cada subred habilitada (incluyendo OPNsense y switches si existen como fila en `hosts`).
- Los puertos abiertos se guardan en `services` (`is_open = 1`). Al terminar cada barrido, los servicios no vistos en esa ejecución se marcan como `is_open = 0`.
- En `web/api.php`:
  - `api.php?a=hosts` incluye `open_ports` por host.
  - `api.php?a=host&id=<ID>` incluye el detalle completo en `services`.
  - `api.php?a=device&id=<ID>` devuelve contadores SNMP (`n_ifaces`, `n_macs`, `n_arp`, `n_lldp`) y, si se aplicó el cruce con `hosts`/`services`, también `host_id` y `services` para mostrar los puertos abiertos en el panel de **Router / Switch**.
- En `web/index.html`:
  - La pestaña **Equipos** abre `openHost(id)` (que siempre muestra **Servicios abiertos**).
  - En el **Mapa**, al hacer clic en un nodo de tipo `router` o `switch` se abre `openDevice(id)`. Para ver sus puertos directamente desde el mapa, es necesario contar con el cruce `services` en `case 'device'` de `web/api.php` y el renderizado en `showDevice()` de `web/index.html`.

Consulta rápida para verificar puertos abiertos en MySQL:

```sql
SELECT h.id, h.ip, h.hostname, h.label, s.port, s.proto, s.name, s.product, s.version
FROM services s
JOIN hosts h ON h.id = s.host_id
WHERE s.is_open = 1
ORDER BY INET_ATON(h.ip), s.port;
```

## Equipos por Wi-Fi: preguntarle al Access Point (TP-Link)

`ap/tplink_wifi.py` (protocolo `cgi_gdpr` de TP-Link) lista las MAC asociadas, y `bin/wifi.php` las guarda en `wifi_clients`.

En modelos como el **TP-Link TL-WR841HP**, es obligatorio usar conexión TCP persistente y pausa entre peticiones para evitar errores `HTTP 500` y el borrado de `JSESSIONID`:

- `bin/wifi.php` ya invoca el script con `--keepalive --pause 1.5 --json`.
- `bin/wifi.php` actualiza `status='up'` y `last_seen` de los clientes asociados para evitar que `bin/scan.php discover` los marque como `down`.

Puesta en marcha:

```bash
cd /var/www/netmap/ap
sudo cp config.ini.example config.ini && sudo nano config.ini   # URL y clave del AP
sudo chown root:netmap config.ini && sudo chmod 640 config.ini

# Probar el script directamente:
sudo -u netmap python3 tplink_wifi.py --config config.ini --keepalive --pause 1.5 --json
```

Si falla, agrega `--debug` para ver la respuesta cruda del router en cada paso.

## Reiniciar el descubrimiento desde cero (conservando subredes y switches)

Si estás haciendo pruebas y quieres limpiar los datos descubiertos sin borrar `subnets` ni `switches`:

```sql
SET FOREIGN_KEY_CHECKS = 0;
TRUNCATE TABLE services;
TRUNCATE TABLE events;
TRUNCATE TABLE scans;
TRUNCATE TABLE wifi_clients;
TRUNCATE TABLE mac_table;
TRUNCATE TABLE mac_memory;
TRUNCATE TABLE arp;
TRUNCATE TABLE links;
TRUNCATE TABLE ifaces;
TRUNCATE TABLE hosts;
SET FOREIGN_KEY_CHECKS = 1;
```

Luego vuelve a ejecutar `wifi.php`, `scan.php discover`, `snmp.php` y `scan.php ports`.

## Editar y eliminar equipos

Haz clic en un equipo (en el mapa o en la tabla) para abrir su panel:

- **Editar datos:** nombre, tipo, icono, ubicación, conexión y notas. La IP, la MAC y el fabricante los detecta el escaneo y no se editan.
- **Eliminar equipo:** lo borra con sus servicios y notas. Si sigue conectado, volverá a aparecer en el próximo descubrimiento.
- **Quitar caídos** (pestaña Equipos): elimina de una vez todos los que figuran como caídos.

Estas acciones usan `POST` con cabecera `X-NetMap: 1` y verificación de `Origin`.

## Estructura

```
ap/tplink_wifi.py  consulta clientes Wi-Fi en TP-Link (--keepalive --pause 1.5)
ap/config.ini      credenciales del AP (no versionar)
bin/scan.php       nmap: descubrimiento (discover) y servicios (ports [--os])
bin/wifi.php       clientes Wi-Fi del Access Point (guarda en wifi_clients)
bin/snmp.php       SNMP: interfaces, MAC por puerto, LLDP, ARP
bin/migrate.php    actualiza la base de datos (idempotente)
lib/consultas.php  tu clase App\Consultas (sin cambios)
lib/hosts.php      funciones compartidas (alta de equipos, ARP, fabricante por MAC)
lib/Db.php         adaptador: usa Consultas para todo el acceso a MySQL
lib/bootstrap.php
web/index.html     interfaz
web/api.php        API JSON (lectura y edición)
web/icons/         tus imágenes propias para los equipos
sql/schema.sql
deploy/            Apache y cron (netmap.cron)
