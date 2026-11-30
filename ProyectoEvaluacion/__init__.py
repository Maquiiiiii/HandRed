from django.db.backends.mysql.base import DatabaseFeatures
from django.db.backends.mysql.schema import DatabaseSchemaEditor
from django.db.utils import OperationalError

DatabaseFeatures.minimum_database_version = (10, 4)
DatabaseFeatures.can_return_columns_from_insert = False

_original_create_model = DatabaseSchemaEditor.create_model
_original_add_field = DatabaseSchemaEditor.add_field


def _safe_has_native_uuid_field(self):
    try:
        return bool(self.connection.mysql_is_mariadb)
    except OperationalError:
        return False


DatabaseFeatures.has_native_uuid_field = property(_safe_has_native_uuid_field)


def _safe_create_model(self, model):
    if self.connection.vendor != 'mysql':
        return _original_create_model(self, model)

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
        for field in model._meta.local_many_to_many:
            through = getattr(field.remote_field, 'through', None)
            if through is not None and through._meta.auto_created:
                _safe_create_model(self, through)
        return

    return _original_create_model(self, model)


def _safe_add_field(self, model, field):
    if self.connection.vendor != 'mysql':
        return _original_add_field(self, model, field)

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
