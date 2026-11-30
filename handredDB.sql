-- ============================================================================
-- HandRed — Script SQL de Esquema Oficial (MySQL / MariaDB 10.4+)
-- Alineado con Aplicacion/models.py y ProyectoEvaluacion/settings.py
-- ============================================================================
-- Base de datos configurada en Django: `handred` (charset utf8mb4).
-- Reemplaza por completo el esquema heredado `handred1`.
--
-- Equivalencia entre modelos de Django (`Aplicacion/models.py`) y tablas SQL:
--   - Aplicacion.Rol                -> `roles`
--   - Aplicacion.Perfil             -> `aplicacion_perfil`
--   - Aplicacion.LoginSecurityAudit -> `aplicacion_login_security_audit`
--   - Aplicacion.Usuario            -> `usuarios`
--   - Aplicacion.Ubicacion          -> `ubicaciones`
--   - Aplicacion.CentroAcopio       -> `centros_acopio`
--   - Aplicacion.Catastrofe         -> `Aplicacion_catastrofe`
--   - Aplicacion.Donacion           -> `Aplicacion_donacion`
--
-- Nota de despliegue:
--   Se incluye la definición compatible de `auth_user` para que las claves
--   foráneas (`Aplicacion_donacion`, `aplicacion_perfil`,
--   `aplicacion_login_security_audit`) se creen sin Error 150 incluso si
--   phpMyAdmin o el cliente SQL mantiene `FOREIGN_KEY_CHECKS = 1`.
--   Tras importar este archivo en MySQL/MariaDB, ejecutar:
--     python manage.py migrate
--   para generar el resto de las tablas nativas de Django (`django_session`, etc.).
-- ============================================================================

SET SQL_MODE = "STRICT_TRANS_TABLES,NO_AUTO_VALUE_ON_ZERO";
SET time_zone = "+00:00";
SET NAMES utf8mb4;
SET FOREIGN_KEY_CHECKS = 0;

CREATE DATABASE IF NOT EXISTS `handred`
  DEFAULT CHARACTER SET utf8mb4
  DEFAULT COLLATE utf8mb4_unicode_ci;

USE `handred`;

-- ----------------------------------------------------------------------------
-- 0. Usuarios base de Django Auth (`auth_user`, requerida por FKs posteriores)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `auth_user` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `password` varchar(128) NOT NULL,
  `last_login` datetime(6) DEFAULT NULL,
  `is_superuser` tinyint(1) NOT NULL,
  `username` varchar(150) NOT NULL,
  `first_name` varchar(150) NOT NULL,
  `last_name` varchar(150) NOT NULL,
  `email` varchar(254) NOT NULL,
  `is_staff` tinyint(1) NOT NULL,
  `is_active` tinyint(1) NOT NULL,
  `date_joined` datetime(6) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `username` (`username`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 1. Roles del sistema (`Aplicacion.Rol` -> `roles`)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `roles` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `nombre` varchar(50) NOT NULL,
  `descripcion` longtext DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_roles_nombre` (`nombre`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 2. Usuarios operativos de dominio (`Aplicacion.Usuario` -> `usuarios`)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `usuarios` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `rol_id` int(11) NOT NULL,
  `username` varchar(150) NOT NULL,
  `email` varchar(150) NOT NULL,
  `password_hash` varchar(255) NOT NULL,
  `nombres` varchar(100) NOT NULL,
  `apellidos` varchar(100) NOT NULL,
  `telefono` varchar(20) DEFAULT NULL,
  `activo` tinyint(1) NOT NULL DEFAULT 1,
  `fecha_registro` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_usuarios_username` (`username`),
  UNIQUE KEY `uq_usuarios_email` (`email`),
  KEY `idx_usuarios_rol_id` (`rol_id`),
  CONSTRAINT `fk_usuarios_rol`
    FOREIGN KEY (`rol_id`) REFERENCES `roles` (`id`)
    ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 3. Ubicaciones territoriales (`Aplicacion.Ubicacion` -> `ubicaciones`)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `ubicaciones` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `region` varchar(100) NOT NULL,
  `comuna` varchar(100) NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_ubicaciones_region_comuna` (`region`, `comuna`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 4. Centros de acopio (`Aplicacion.CentroAcopio` -> `centros_acopio`)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `centros_acopio` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `ubicacion_id` int(11) NOT NULL,
  `coordinador_id` int(11) NOT NULL,
  `nombre` varchar(150) NOT NULL,
  `direccion` varchar(255) NOT NULL,
  `capacidad_maxima_m3` decimal(8,2) DEFAULT NULL,
  `estado` varchar(30) NOT NULL DEFAULT 'OPERATIVO',
  PRIMARY KEY (`id`),
  KEY `idx_centros_ubicacion_id` (`ubicacion_id`),
  KEY `idx_centros_coordinador_id` (`coordinador_id`),
  CONSTRAINT `fk_centros_ubicacion`
    FOREIGN KEY (`ubicacion_id`) REFERENCES `ubicaciones` (`id`)
    ON DELETE RESTRICT ON UPDATE CASCADE,
  CONSTRAINT `fk_centros_coordinador`
    FOREIGN KEY (`coordinador_id`) REFERENCES `usuarios` (`id`)
    ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 5. Catástrofes y alertas (`Aplicacion.Catastrofe` -> `Aplicacion_catastrofe`)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `Aplicacion_catastrofe` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `titulo` varchar(150) NOT NULL,
  `tipo` varchar(20) NOT NULL,
  `ubicacion` varchar(100) NOT NULL,
  `ubicacion_territorial_id` int(11) DEFAULT NULL,
  `descripcion` longtext NOT NULL,
  `imagen_url` varchar(200) NOT NULL,
  `activa` tinyint(1) NOT NULL DEFAULT 1,
  `fecha_ocurrencia` date NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_catastrofe_ubicacion_territorial_id` (`ubicacion_territorial_id`),
  CONSTRAINT `fk_catastrofe_ubicacion_territorial`
    FOREIGN KEY (`ubicacion_territorial_id`) REFERENCES `ubicaciones` (`id`)
    ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 6. Donaciones (`Aplicacion.Donacion` -> `Aplicacion_donacion`)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `Aplicacion_donacion` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `catastrofe_id` bigint(20) NOT NULL,
  `usuario_donante_id` int(11) DEFAULT NULL,
  `nombre_donante` varchar(100) NOT NULL,
  `correo_donante` varchar(254) NOT NULL,
  `tipo` varchar(10) NOT NULL,
  `monto_estimado` decimal(12,2) NOT NULL DEFAULT 0.00,
  `detalle_o_monto` varchar(200) NOT NULL,
  `estado` varchar(20) NOT NULL DEFAULT 'REGISTRADA',
  `fecha_registro` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  PRIMARY KEY (`id`),
  KEY `idx_donacion_catastrofe_id` (`catastrofe_id`),
  KEY `idx_donacion_usuario_donante_id` (`usuario_donante_id`),
  CONSTRAINT `fk_donacion_catastrofe`
    FOREIGN KEY (`catastrofe_id`) REFERENCES `Aplicacion_catastrofe` (`id`)
    ON DELETE RESTRICT ON UPDATE CASCADE,
  CONSTRAINT `fk_donacion_usuario_donante`
    FOREIGN KEY (`usuario_donante_id`) REFERENCES `auth_user` (`id`)
    ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 7. Perfil extendido de Django Auth (`Aplicacion.Perfil` -> `aplicacion_perfil`)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `aplicacion_perfil` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) NOT NULL,
  `rol` varchar(30) NOT NULL DEFAULT 'DONANTE',
  `rut` varchar(20) DEFAULT NULL,
  `telefono` varchar(20) DEFAULT NULL,
  `organizacion` varchar(150) DEFAULT NULL,
  `preferencia_notificaciones` tinyint(1) NOT NULL DEFAULT 1,
  `intentos_fallidos` int(10) unsigned NOT NULL DEFAULT 0,
  `ultimo_intento_fallido` datetime(6) DEFAULT NULL,
  `bloqueado_hasta` datetime(6) DEFAULT NULL,
  `is_banned` tinyint(1) NOT NULL DEFAULT 0,
  `ip_ultimo_intento` char(39) DEFAULT NULL,
  `fecha_actualizacion` datetime(6) NOT NULL DEFAULT current_timestamp(6) ON UPDATE current_timestamp(6),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_aplicacion_perfil_user_id` (`user_id`),
  CONSTRAINT `fk_aplicacion_perfil_auth_user`
    FOREIGN KEY (`user_id`) REFERENCES `auth_user` (`id`)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 8. Auditoría antifuerza bruta (`Aplicacion.LoginSecurityAudit` -> `aplicacion_login_security_audit`)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `aplicacion_login_security_audit` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) DEFAULT NULL,
  `username` varchar(150) NOT NULL,
  `ip_address` char(39) DEFAULT NULL,
  `intentos_fallidos` int(10) unsigned NOT NULL DEFAULT 0,
  `ultimo_fallo` datetime(6) DEFAULT NULL,
  `estado_bloqueo` varchar(20) NOT NULL DEFAULT 'NORMAL',
  `bloqueado_hasta` datetime(6) DEFAULT NULL,
  `is_banned` tinyint(1) NOT NULL DEFAULT 0,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_login_audit_user_id` (`user_id`),
  UNIQUE KEY `uq_login_audit_username` (`username`),
  CONSTRAINT `fk_login_audit_auth_user`
    FOREIGN KEY (`user_id`) REFERENCES `auth_user` (`id`)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- Datos base idempotentes de roles del sistema
-- ----------------------------------------------------------------------------
INSERT IGNORE INTO `roles` (`nombre`, `descripcion`) VALUES
  ('ADMINISTRADOR', 'Administrador / Superadmin del sistema'),
  ('COORDINADOR', 'Coordinador / Gestor de Centro de Acopio'),
  ('TRANSPORTISTA', 'Transportista Logístico de Despachos'),
  ('DONANTE', 'Donante / Voluntario Solidario');

SET FOREIGN_KEY_CHECKS = 1;
