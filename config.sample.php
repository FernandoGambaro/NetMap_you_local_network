<?php
// Copiar a config.php y editar. Las credenciales de MySQL van en .env (no aquí).
return [
    'nmap' => '/usr/bin/nmap',
    'snmpwalk' => '/usr/bin/snmpbulkwalk',
    // Puertos TCP más comunes a revisar en el escaneo de servicios
    'top_ports' => 200,
    // Si nmap tiene capabilities (setcap) y se ejecuta como usuario no root
    'privileged' => true,
    'timezone' => 'America/Montevideo',

    // Access Points a los que se les pregunta qué equipos tienen conectados por WiFi (ver ap/tplink_wifi.py)
    'python' => '/usr/bin/python3',
    'wifi_aps' => [
        [
            'ip' => '192.168.1.2',
            'script' => '/var/www/netmap/ap/tplink_wifi.py',
            'config' => '/var/www/netmap/ap/config.ini'
        ]
    ],
];
