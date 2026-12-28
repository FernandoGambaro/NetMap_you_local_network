-- phpMyAdmin SQL Dump
-- version 5.2.3-1.fc43.remi
-- https://www.phpmyadmin.net/
--
-- Servidor: localhost
-- Tiempo de generación: 28-12-2026 a las 00:11:35
-- Versión del servidor: 10.11.18-MariaDB
-- Versión de PHP: 8.5.14

SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
START TRANSACTION;
SET time_zone = "+00:00";


/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!40101 SET NAMES utf8mb4 */;

--
-- Base de datos: `netmap`
--

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `arp`
--

CREATE TABLE `arp` (
  `id` int(10) UNSIGNED NOT NULL,
  `switch_id` int(10) UNSIGNED NOT NULL,
  `ip` varchar(45) NOT NULL,
  `mac` char(17) NOT NULL,
  `if_index` int(10) UNSIGNED NOT NULL DEFAULT 0,
  `port_name` varchar(60) NOT NULL DEFAULT '',
  `last_seen` datetime NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `device_ips`
--

CREATE TABLE `device_ips` (
  `id` int(10) UNSIGNED NOT NULL,
  `switch_id` int(10) UNSIGNED NOT NULL,
  `ip` varchar(45) NOT NULL,
  `if_index` int(10) UNSIGNED NOT NULL DEFAULT 0,
  `last_seen` datetime NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `events`
--

CREATE TABLE `events` (
  `id` int(10) UNSIGNED NOT NULL,
  `host_id` int(10) UNSIGNED DEFAULT NULL,
  `type` enum('new','down','up','mac_changed','port_changed') NOT NULL,
  `detail` varchar(255) DEFAULT NULL,
  `created_at` datetime NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `hosts`
--

CREATE TABLE `hosts` (
  `id` int(10) UNSIGNED NOT NULL,
  `subnet_id` int(10) UNSIGNED NOT NULL,
  `ip` varchar(45) NOT NULL,
  `mac` char(17) DEFAULT NULL,
  `vendor` varchar(120) DEFAULT NULL,
  `hostname` varchar(255) DEFAULT NULL,
  `label` varchar(120) DEFAULT NULL,
  `kind` varchar(40) DEFAULT NULL,
  `location` varchar(120) DEFAULT NULL,
  `icon` varchar(60) DEFAULT NULL,
  `link_to` varchar(20) DEFAULT NULL,
  `link_port` varchar(60) DEFAULT NULL,
  `os` varchar(160) DEFAULT NULL,
  `status` enum('up','down') NOT NULL DEFAULT 'up',
  `first_seen` datetime NOT NULL,
  `last_seen` datetime NOT NULL,
  `last_changed` datetime NOT NULL,
  `notes` text DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `ifaces`
--

CREATE TABLE `ifaces` (
  `id` int(10) UNSIGNED NOT NULL,
  `switch_id` int(10) UNSIGNED NOT NULL,
  `if_index` int(10) UNSIGNED NOT NULL,
  `name` varchar(60) NOT NULL,
  `mac` char(17) NOT NULL,
  `last_seen` datetime NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `links`
--

CREATE TABLE `links` (
  `id` int(10) UNSIGNED NOT NULL,
  `switch_id` int(10) UNSIGNED NOT NULL,
  `lldp_key` varchar(40) NOT NULL,
  `if_index` int(10) UNSIGNED NOT NULL,
  `port_name` varchar(60) NOT NULL,
  `remote_name` varchar(120) DEFAULT NULL,
  `remote_port` varchar(120) DEFAULT NULL,
  `remote_mac` char(17) DEFAULT NULL,
  `last_seen` datetime NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `mac_memory`
--

CREATE TABLE `mac_memory` (
  `id` int(10) UNSIGNED NOT NULL,
  `switch_id` int(10) UNSIGNED NOT NULL,
  `mac` char(17) NOT NULL,
  `if_index` int(10) UNSIGNED NOT NULL,
  `port_name` varchar(60) NOT NULL,
  `last_seen` datetime NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `mac_table`
--

CREATE TABLE `mac_table` (
  `id` int(10) UNSIGNED NOT NULL,
  `switch_id` int(10) UNSIGNED NOT NULL,
  `mac` char(17) NOT NULL,
  `vlan` smallint(5) UNSIGNED NOT NULL DEFAULT 0,
  `if_index` int(10) UNSIGNED NOT NULL,
  `port_name` varchar(60) NOT NULL,
  `last_seen` datetime NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `scans`
--

CREATE TABLE `scans` (
  `id` int(10) UNSIGNED NOT NULL,
  `kind` enum('discover','ports','snmp') NOT NULL,
  `subnet_id` int(10) UNSIGNED DEFAULT NULL,
  `started_at` datetime NOT NULL,
  `finished_at` datetime DEFAULT NULL,
  `hosts_up` int(10) UNSIGNED DEFAULT NULL,
  `status` enum('running','ok','error') NOT NULL DEFAULT 'running',
  `message` varchar(255) DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `services`
--

CREATE TABLE `services` (
  `id` int(10) UNSIGNED NOT NULL,
  `host_id` int(10) UNSIGNED NOT NULL,
  `port` smallint(5) UNSIGNED NOT NULL,
  `proto` enum('tcp','udp') NOT NULL DEFAULT 'tcp',
  `name` varchar(60) DEFAULT NULL,
  `product` varchar(120) DEFAULT NULL,
  `version` varchar(80) DEFAULT NULL,
  `is_open` tinyint(1) NOT NULL DEFAULT 1,
  `first_seen` datetime NOT NULL,
  `last_seen` datetime NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `subnets`
--

CREATE TABLE `subnets` (
  `id` int(10) UNSIGNED NOT NULL,
  `name` varchar(80) NOT NULL,
  `cidr` varchar(43) NOT NULL,
  `enabled` tinyint(1) NOT NULL DEFAULT 1
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `switches`
--

CREATE TABLE `switches` (
  `id` int(10) UNSIGNED NOT NULL,
  `name` varchar(80) NOT NULL,
  `ip` varchar(45) NOT NULL,
  `role` enum('switch','router') NOT NULL DEFAULT 'switch',
  `icon` varchar(60) DEFAULT NULL,
  `link_to` varchar(20) DEFAULT NULL,
  `link_port` varchar(60) DEFAULT NULL,
  `community` varchar(80) NOT NULL DEFAULT 'public',
  `sysname` varchar(120) DEFAULT NULL,
  `enabled` tinyint(1) NOT NULL DEFAULT 1,
  `last_poll` datetime DEFAULT NULL,
  `last_error` varchar(255) DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `wifi_clients`
--

CREATE TABLE `wifi_clients` (
  `id` int(10) UNSIGNED NOT NULL,
  `ap_ip` varchar(45) NOT NULL,
  `mac` char(17) NOT NULL,
  `hostname` varchar(120) DEFAULT NULL,
  `rx` bigint(20) UNSIGNED NOT NULL DEFAULT 0,
  `tx` bigint(20) UNSIGNED NOT NULL DEFAULT 0,
  `last_seen` datetime NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

--
-- Índices para tablas volcadas
--

--
-- Indices de la tabla `arp`
--
ALTER TABLE `arp`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `u_arp` (`switch_id`,`ip`),
  ADD KEY `k_mac` (`mac`);

--
-- Indices de la tabla `device_ips`
--
ALTER TABLE `device_ips`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `u_dip` (`switch_id`,`ip`);

--
-- Indices de la tabla `events`
--
ALTER TABLE `events`
  ADD PRIMARY KEY (`id`),
  ADD KEY `k_created` (`created_at`),
  ADD KEY `fk_e_host` (`host_id`);

--
-- Indices de la tabla `hosts`
--
ALTER TABLE `hosts`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `ip` (`ip`),
  ADD KEY `k_mac` (`mac`),
  ADD KEY `k_subnet` (`subnet_id`);

--
-- Indices de la tabla `ifaces`
--
ALTER TABLE `ifaces`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `u_if` (`switch_id`,`if_index`),
  ADD KEY `k_mac` (`mac`);

--
-- Indices de la tabla `links`
--
ALTER TABLE `links`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `u_lldp` (`switch_id`,`lldp_key`);

--
-- Indices de la tabla `mac_memory`
--
ALTER TABLE `mac_memory`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `u_mem` (`switch_id`,`mac`),
  ADD KEY `k_mac` (`mac`);

--
-- Indices de la tabla `mac_table`
--
ALTER TABLE `mac_table`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `u_mac` (`switch_id`,`mac`,`vlan`),
  ADD KEY `k_mac` (`mac`);

--
-- Indices de la tabla `scans`
--
ALTER TABLE `scans`
  ADD PRIMARY KEY (`id`),
  ADD KEY `k_kind` (`kind`,`started_at`);

--
-- Indices de la tabla `services`
--
ALTER TABLE `services`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `u_svc` (`host_id`,`port`,`proto`);

--
-- Indices de la tabla `subnets`
--
ALTER TABLE `subnets`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `cidr` (`cidr`);

--
-- Indices de la tabla `switches`
--
ALTER TABLE `switches`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `ip` (`ip`);

--
-- Indices de la tabla `wifi_clients`
--
ALTER TABLE `wifi_clients`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `u_wifi` (`ap_ip`,`mac`),
  ADD KEY `k_mac` (`mac`);

--
-- AUTO_INCREMENT de las tablas volcadas
--

--
-- AUTO_INCREMENT de la tabla `arp`
--
ALTER TABLE `arp`
  MODIFY `id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT de la tabla `device_ips`
--
ALTER TABLE `device_ips`
  MODIFY `id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT de la tabla `events`
--
ALTER TABLE `events`
  MODIFY `id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT de la tabla `hosts`
--
ALTER TABLE `hosts`
  MODIFY `id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT de la tabla `ifaces`
--
ALTER TABLE `ifaces`
  MODIFY `id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT de la tabla `links`
--
ALTER TABLE `links`
  MODIFY `id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT de la tabla `mac_memory`
--
ALTER TABLE `mac_memory`
  MODIFY `id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT de la tabla `mac_table`
--
ALTER TABLE `mac_table`
  MODIFY `id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT de la tabla `scans`
--
ALTER TABLE `scans`
  MODIFY `id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT de la tabla `services`
--
ALTER TABLE `services`
  MODIFY `id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT de la tabla `subnets`
--
ALTER TABLE `subnets`
  MODIFY `id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT de la tabla `switches`
--
ALTER TABLE `switches`
  MODIFY `id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT de la tabla `wifi_clients`
--
ALTER TABLE `wifi_clients`
  MODIFY `id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT;

--
-- Restricciones para tablas volcadas
--

--
-- Filtros para la tabla `arp`
--
ALTER TABLE `arp`
  ADD CONSTRAINT `fk_a_sw` FOREIGN KEY (`switch_id`) REFERENCES `switches` (`id`) ON DELETE CASCADE;

--
-- Filtros para la tabla `device_ips`
--
ALTER TABLE `device_ips`
  ADD CONSTRAINT `fk_d_sw` FOREIGN KEY (`switch_id`) REFERENCES `switches` (`id`) ON DELETE CASCADE;

--
-- Filtros para la tabla `events`
--
ALTER TABLE `events`
  ADD CONSTRAINT `fk_e_host` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE SET NULL;

--
-- Filtros para la tabla `hosts`
--
ALTER TABLE `hosts`
  ADD CONSTRAINT `fk_h_sub` FOREIGN KEY (`subnet_id`) REFERENCES `subnets` (`id`) ON DELETE CASCADE;

--
-- Filtros para la tabla `ifaces`
--
ALTER TABLE `ifaces`
  ADD CONSTRAINT `fk_i_sw` FOREIGN KEY (`switch_id`) REFERENCES `switches` (`id`) ON DELETE CASCADE;

--
-- Filtros para la tabla `links`
--
ALTER TABLE `links`
  ADD CONSTRAINT `fk_l_sw` FOREIGN KEY (`switch_id`) REFERENCES `switches` (`id`) ON DELETE CASCADE;

--
-- Filtros para la tabla `mac_memory`
--
ALTER TABLE `mac_memory`
  ADD CONSTRAINT `fk_mm_sw` FOREIGN KEY (`switch_id`) REFERENCES `switches` (`id`) ON DELETE CASCADE;

--
-- Filtros para la tabla `mac_table`
--
ALTER TABLE `mac_table`
  ADD CONSTRAINT `fk_m_sw` FOREIGN KEY (`switch_id`) REFERENCES `switches` (`id`) ON DELETE CASCADE;

--
-- Filtros para la tabla `services`
--
ALTER TABLE `services`
  ADD CONSTRAINT `fk_s_host` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE;
COMMIT;

/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
