"""
Inicialización del paquete de configuración ProyectoEvaluacion.

Incluye ajustes de compatibilidad e idempotencia para el motor MySQL / MariaDB (XAMPP):
1. Compatibilidad con MariaDB 10.4 (desactiva INSERT ... RETURNING introducido en MariaDB 10.5).
2. Idempotencia en el ciclo de migraciones (DatabaseSchemaEditor): evita colisiones
   de tablas duplicadas (Error 1050: Table already exists) cuando se ejecuta
   `python manage.py migrate` sobre una base de datos que ya contiene tablas
   importadas desde `handredDB.sql`, sin requerir el uso de `--fake`.
"""

from django.db.backends.mysql.base import DatabaseFeatures
from django.db.backends.mysql.schema import DatabaseSchemaEditor

# 1. Compatibilidad de versión para MariaDB 10.4 (XAMPP)
DatabaseFeatures.minimum_database_version = (10, 4)
DatabaseFeatures.can_return_columns_from_insert = False

# 2. Protección idempotente en creación de tablas y columnas durante `migrate`
_original_create_model = DatabaseSchemaEditor.create_model
_original_add_field = DatabaseSchemaEditor.add_field


def _safe_create_model(self, model):
    """
    Crea la tabla en MySQL solo si no existe previamente. Si la tabla ya fue creada
    (por ejemplo, mediante un script SQL base), sincroniza únicamente las columnas faltantes.
    """
    table_name = model._meta.db_table
    existing_tables = {t.lower() for t in self.connection.introspection.table_names()}

    if table_name.lower() in existing_tables:
        with self.connection.cursor() as cursor:
            existing_columns = {
                col.name.lower()
                for col in self.connection.introspection.get_table_description(cursor, table_name)
            }
        for field in model._meta.local_fields:
            if field.column.lower() not in existing_columns:
                _original_add_field(self, model, field)
        return

    return _original_create_model(self, model)


def _safe_add_field(self, model, field):
    """
    Agrega una columna a una tabla existente solo si dicha columna aún no existe.
    """
    table_name = model._meta.db_table
    existing_tables = {t.lower() for t in self.connection.introspection.table_names()}

    if table_name.lower() in existing_tables:
        with self.connection.cursor() as cursor:
            existing_columns = {
                col.name.lower()
                for col in self.connection.introspection.get_table_description(cursor, table_name)
            }
        if field.column.lower() in existing_columns:
            return

    return _original_add_field(self, model, field)


DatabaseSchemaEditor.create_model = _safe_create_model
DatabaseSchemaEditor.add_field = _safe_add_field
