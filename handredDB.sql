-- phpMyAdmin SQL Dump
-- version 5.2.1
-- https://www.phpmyadmin.net/
--
-- Servidor: 127.0.0.1
-- Tiempo de generación: 25-09-2026 a las 19:35:49
-- Versión del servidor: 10.4.32-MariaDB
-- Versión de PHP: 8.2.12

SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
START TRANSACTION;
SET time_zone = "+00:00";


/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!40101 SET NAMES utf8mb4 */;

--
-- Base de datos: `handred1`
--

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `centros_acopio`
--

CREATE TABLE `centros_acopio` (
  `id` int(11) NOT NULL,
  `ubicacion_id` int(11) NOT NULL,
  `coordinador_id` int(11) NOT NULL,
  `nombre` varchar(150) NOT NULL,
  `direccion` varchar(255) NOT NULL,
  `capacidad_maxima_m3` decimal(8,2) DEFAULT NULL,
  `estado` varchar(30) NOT NULL DEFAULT 'OPERATIVO'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `donaciones`
--

CREATE TABLE `donaciones` (
  `id` int(11) NOT NULL,
  `evento_id` int(11) NOT NULL,
  `usuario_id` int(11) NOT NULL,
  `estado` varchar(30) NOT NULL DEFAULT 'REGISTRADA',
  `fecha_registro` timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `donaciones_materiales`
--

CREATE TABLE `donaciones_materiales` (
  `donacion_id` int(11) NOT NULL,
  `centro_acopio_id` int(11) NOT NULL,
  `requerimiento_id` int(11) NOT NULL,
  `envio_id` int(11) DEFAULT NULL,
  `categoria_general` varchar(50) NOT NULL,
  `subcategoria` varchar(50) NOT NULL,
  `descripcion` varchar(200) NOT NULL,
  `cantidad` decimal(8,2) NOT NULL,
  `unidad_medida` varchar(20) NOT NULL,
  `condicion_estado` varchar(30) NOT NULL,
  `fecha_vencimiento` date DEFAULT NULL,
  `requiere_refrigeracion` tinyint(1) DEFAULT 0,
  `detalle_adicional` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`detalle_adicional`))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `donaciones_monetarias`
--

CREATE TABLE `donaciones_monetarias` (
  `donacion_id` int(11) NOT NULL,
  `monto` decimal(12,2) NOT NULL,
  `moneda` varchar(3) NOT NULL DEFAULT 'USD',
  `monto_en_usd` decimal(12,2) NOT NULL,
  `tasa_cambio_a_usd` decimal(12,6) NOT NULL DEFAULT 1.000000,
  `metodo_pago` varchar(50) NOT NULL,
  `comprobante_transaccion` varchar(100) DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `envios_despacho`
--

CREATE TABLE `envios_despacho` (
  `id` int(11) NOT NULL,
  `centro_acopio_id` int(11) NOT NULL,
  `transportista_id` int(11) NOT NULL,
  `evento_id` int(11) NOT NULL,
  `fecha_salida` timestamp NULL DEFAULT NULL,
  `fecha_entrega` timestamp NULL DEFAULT NULL,
  `estado` varchar(30) NOT NULL DEFAULT 'PREPARACION'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `eventos`
--

CREATE TABLE `eventos` (
  `id` int(11) NOT NULL,
  `ubicacion_id` int(11) NOT NULL,
  `creado_por_usuario_id` int(11) NOT NULL,
  `titulo` varchar(150) NOT NULL,
  `descripcion` text NOT NULL,
  `imagen_url` varchar(500) DEFAULT NULL,
  `activa` tinyint(1) NOT NULL DEFAULT 1,
  `fecha_ocurrencia` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `eventos_incendios`
--

CREATE TABLE `eventos_incendios` (
  `evento_id` int(11) NOT NULL,
  `tipo_incendio` varchar(50) NOT NULL,
  `hectareas_afectadas` decimal(8,2) NOT NULL DEFAULT 0.00,
  `nivel_alerta` varchar(30) NOT NULL,
  `viento_velocidad_kmh` decimal(5,2) DEFAULT NULL,
  `humedad_porcentaje` decimal(5,2) DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `eventos_inundaciones`
--

CREATE TABLE `eventos_inundaciones` (
  `evento_id` int(11) NOT NULL,
  `causa` varchar(100) NOT NULL,
  `nivel_agua_metros` decimal(4,2) NOT NULL,
  `caudal_m3s` decimal(8,2) DEFAULT NULL,
  `area_inundada_km2` decimal(6,2) DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `eventos_terremotos`
--

CREATE TABLE `eventos_terremotos` (
  `evento_id` int(11) NOT NULL,
  `magnitud` decimal(3,1) NOT NULL,
  `profundidad_km` decimal(6,2) NOT NULL,
  `epicentro_lat` decimal(9,6) NOT NULL,
  `epicentro_long` decimal(9,6) NOT NULL,
  `radio_afectacion_km` decimal(6,2) NOT NULL,
  `alerta_tsunami` tinyint(1) NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `eventos_tsunamis`
--

CREATE TABLE `eventos_tsunamis` (
  `evento_id` int(11) NOT NULL,
  `altura_ola_metros` decimal(4,2) NOT NULL,
  `tiempo_arribo_estimado` timestamp NULL DEFAULT NULL,
  `distancia_inundacion_costera_metros` decimal(6,2) DEFAULT NULL,
  `alerta_vigente` tinyint(1) NOT NULL DEFAULT 1
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------


-- --------------------------------------------------------


-- --------------------------------------------------------


-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `requerimientos_evento`
--

CREATE TABLE `requerimientos_evento` (
  `id` int(11) NOT NULL,
  `evento_id` int(11) NOT NULL,
  `categoria` varchar(50) NOT NULL,
  `descripcion_item` varchar(150) NOT NULL,
  `cantidad_solicitada` decimal(8,2) NOT NULL,
  `cantidad_reunida` decimal(8,2) NOT NULL DEFAULT 0.00,
  `prioridad` varchar(20) NOT NULL DEFAULT 'ALTA'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `roles`
--

CREATE TABLE `roles` (
  `id` int(11) NOT NULL,
  `nombre` varchar(50) NOT NULL,
  `descripcion` text DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `ubicaciones`
--

CREATE TABLE `ubicaciones` (
  `id` int(11) NOT NULL,
  `region` varchar(100) NOT NULL,
  `comuna` varchar(100) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Estructura de tabla para la tabla `usuarios`
--

CREATE TABLE `usuarios` (
  `id` int(11) NOT NULL,
  `rol_id` int(11) NOT NULL,
  `username` varchar(150) NOT NULL,
  `email` varchar(150) NOT NULL,
  `password_hash` varchar(255) NOT NULL,
  `nombres` varchar(100) NOT NULL,
  `apellidos` varchar(100) NOT NULL,
  `telefono` varchar(20) DEFAULT NULL,
  `activo` tinyint(1) NOT NULL DEFAULT 1,
  `fecha_registro` timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

--
-- Índices para tablas volcadas
--

--
-- Indices de la tabla `centros_acopio`
--
ALTER TABLE `centros_acopio`
  ADD PRIMARY KEY (`id`),
  ADD KEY `fk_centros_ubicacion` (`ubicacion_id`),
  ADD KEY `fk_centros_coordinador` (`coordinador_id`);

--
-- Indices de la tabla `donaciones`
--
ALTER TABLE `donaciones`
  ADD PRIMARY KEY (`id`),
  ADD KEY `fk_donaciones_evento` (`evento_id`),
  ADD KEY `fk_donaciones_usuario` (`usuario_id`);

--
-- Indices de la tabla `donaciones_materiales`
--
ALTER TABLE `donaciones_materiales`
  ADD PRIMARY KEY (`donacion_id`),
  ADD KEY `fk_donaciones_mat_centro` (`centro_acopio_id`),
  ADD KEY `fk_donaciones_mat_requerimiento` (`requerimiento_id`),
  ADD KEY `fk_donaciones_mat_envio` (`envio_id`);

--
-- Indices de la tabla `donaciones_monetarias`
--
ALTER TABLE `donaciones_monetarias`
  ADD PRIMARY KEY (`donacion_id`);

--
-- Indices de la tabla `envios_despacho`
--
ALTER TABLE `envios_despacho`
  ADD PRIMARY KEY (`id`),
  ADD KEY `fk_envios_centro` (`centro_acopio_id`),
  ADD KEY `fk_envios_transportista` (`transportista_id`),
  ADD KEY `fk_envios_evento` (`evento_id`);

--
-- Indices de la tabla `eventos`
--
ALTER TABLE `eventos`
  ADD PRIMARY KEY (`id`),
  ADD KEY `fk_eventos_ubicacion` (`ubicacion_id`),
  ADD KEY `fk_eventos_creado_por` (`creado_por_usuario_id`);

--
-- Indices de la tabla `eventos_incendios`
--
ALTER TABLE `eventos_incendios`
  ADD PRIMARY KEY (`evento_id`);

--
-- Indices de la tabla `eventos_inundaciones`
--
ALTER TABLE `eventos_inundaciones`
  ADD PRIMARY KEY (`evento_id`);

--
-- Indices de la tabla `eventos_terremotos`
--
ALTER TABLE `eventos_terremotos`
  ADD PRIMARY KEY (`evento_id`);

--
-- Indices de la tabla `eventos_tsunamis`
--
ALTER TABLE `eventos_tsunamis`
  ADD PRIMARY KEY (`evento_id`);




--
-- Indices de la tabla `requerimientos_evento`
--
ALTER TABLE `requerimientos_evento`
  ADD PRIMARY KEY (`id`),
  ADD KEY `fk_requerimientos_evento` (`evento_id`);

--
-- Indices de la tabla `roles`
--
ALTER TABLE `roles`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `nombre` (`nombre`);

--
-- Indices de la tabla `ubicaciones`
--
ALTER TABLE `ubicaciones`
  ADD PRIMARY KEY (`id`);

--
-- Indices de la tabla `usuarios`
--
ALTER TABLE `usuarios`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `username` (`username`),
  ADD UNIQUE KEY `email` (`email`),
  ADD KEY `fk_usuarios_rol` (`rol_id`);

--
-- AUTO_INCREMENT de las tablas volcadas
--

--
-- AUTO_INCREMENT de la tabla `centros_acopio`
--
ALTER TABLE `centros_acopio`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT de la tabla `donaciones`
--
ALTER TABLE `donaciones`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT de la tabla `envios_despacho`
--
ALTER TABLE `envios_despacho`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT de la tabla `eventos`
--
ALTER TABLE `eventos`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT de la tabla `requerimientos_evento`
--
ALTER TABLE `requerimientos_evento`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT de la tabla `roles`
--
ALTER TABLE `roles`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT de la tabla `ubicaciones`
--
ALTER TABLE `ubicaciones`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT de la tabla `usuarios`
--
ALTER TABLE `usuarios`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT;

--
-- Restricciones para tablas volcadas
--

--
-- Filtros para la tabla `centros_acopio`
--
ALTER TABLE `centros_acopio`
  ADD CONSTRAINT `fk_centros_coordinador` FOREIGN KEY (`coordinador_id`) REFERENCES `usuarios` (`id`) ON UPDATE CASCADE,
  ADD CONSTRAINT `fk_centros_ubicacion` FOREIGN KEY (`ubicacion_id`) REFERENCES `ubicaciones` (`id`) ON UPDATE CASCADE;

--
-- Filtros para la tabla `donaciones`
--
ALTER TABLE `donaciones`
  ADD CONSTRAINT `fk_donaciones_evento` FOREIGN KEY (`evento_id`) REFERENCES `eventos` (`id`) ON UPDATE CASCADE,
  ADD CONSTRAINT `fk_donaciones_usuario` FOREIGN KEY (`usuario_id`) REFERENCES `usuarios` (`id`) ON UPDATE CASCADE;

--
-- Filtros para la tabla `donaciones_materiales`
--
ALTER TABLE `donaciones_materiales`
  ADD CONSTRAINT `fk_donaciones_mat_centro` FOREIGN KEY (`centro_acopio_id`) REFERENCES `centros_acopio` (`id`) ON UPDATE CASCADE,
  ADD CONSTRAINT `fk_donaciones_mat_donacion` FOREIGN KEY (`donacion_id`) REFERENCES `donaciones` (`id`) ON DELETE CASCADE ON UPDATE CASCADE,
  ADD CONSTRAINT `fk_donaciones_mat_envio` FOREIGN KEY (`envio_id`) REFERENCES `envios_despacho` (`id`) ON DELETE SET NULL ON UPDATE CASCADE,
  ADD CONSTRAINT `fk_donaciones_mat_requerimiento` FOREIGN KEY (`requerimiento_id`) REFERENCES `requerimientos_evento` (`id`) ON UPDATE CASCADE;

--
-- Filtros para la tabla `donaciones_monetarias`
--
ALTER TABLE `donaciones_monetarias`
  ADD CONSTRAINT `fk_donaciones_monetarias_donacion` FOREIGN KEY (`donacion_id`) REFERENCES `donaciones` (`id`) ON DELETE CASCADE ON UPDATE CASCADE;

--
-- Filtros para la tabla `envios_despacho`
--
ALTER TABLE `envios_despacho`
  ADD CONSTRAINT `fk_envios_centro` FOREIGN KEY (`centro_acopio_id`) REFERENCES `centros_acopio` (`id`) ON UPDATE CASCADE,
  ADD CONSTRAINT `fk_envios_evento` FOREIGN KEY (`evento_id`) REFERENCES `eventos` (`id`) ON UPDATE CASCADE,
  ADD CONSTRAINT `fk_envios_transportista` FOREIGN KEY (`transportista_id`) REFERENCES `usuarios` (`id`) ON UPDATE CASCADE;

--
-- Filtros para la tabla `eventos`
--
ALTER TABLE `eventos`
  ADD CONSTRAINT `fk_eventos_creado_por` FOREIGN KEY (`creado_por_usuario_id`) REFERENCES `usuarios` (`id`) ON UPDATE CASCADE,
  ADD CONSTRAINT `fk_eventos_ubicacion` FOREIGN KEY (`ubicacion_id`) REFERENCES `ubicaciones` (`id`) ON UPDATE CASCADE;

--
-- Filtros para la tabla `eventos_incendios`
--
ALTER TABLE `eventos_incendios`
  ADD CONSTRAINT `fk_incendios_evento` FOREIGN KEY (`evento_id`) REFERENCES `eventos` (`id`) ON DELETE CASCADE ON UPDATE CASCADE;

--
-- Filtros para la tabla `eventos_inundaciones`
--
ALTER TABLE `eventos_inundaciones`
  ADD CONSTRAINT `fk_inundaciones_evento` FOREIGN KEY (`evento_id`) REFERENCES `eventos` (`id`) ON DELETE CASCADE ON UPDATE CASCADE;

--
-- Filtros para la tabla `eventos_terremotos`
--
ALTER TABLE `eventos_terremotos`
  ADD CONSTRAINT `fk_terremotos_evento` FOREIGN KEY (`evento_id`) REFERENCES `eventos` (`id`) ON DELETE CASCADE ON UPDATE CASCADE;

--
-- Filtros para la tabla `eventos_tsunamis`
--
ALTER TABLE `eventos_tsunamis`
  ADD CONSTRAINT `fk_tsunamis_evento` FOREIGN KEY (`evento_id`) REFERENCES `eventos` (`id`) ON DELETE CASCADE ON UPDATE CASCADE;




--
-- Filtros para la tabla `requerimientos_evento`
--
ALTER TABLE `requerimientos_evento`
  ADD CONSTRAINT `fk_requerimientos_evento` FOREIGN KEY (`evento_id`) REFERENCES `eventos` (`id`) ON DELETE CASCADE ON UPDATE CASCADE;

--
-- Filtros para la tabla `usuarios`
--
ALTER TABLE `usuarios`
  ADD CONSTRAINT `fk_usuarios_rol` FOREIGN KEY (`rol_id`) REFERENCES `roles` (`id`) ON UPDATE CASCADE;
COMMIT;

/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
