from django.db import migrations, models
import django.db.models.deletion


def unificar_usuarios(apps, schema_editor):
    """Conserva preferencias y vincula centros y despachos con usuarios de forma multi-motor."""
    connection = schema_editor.connection
    alias = connection.alias
    tables = set(connection.introspection.table_names())
    Perfil = apps.get_model('Aplicacion', 'Perfil')
    if 'perfil_donantes' in tables:
        Donante = apps.get_model('Aplicacion', 'PerfilDonante')
        for donante in Donante.objects.using(alias).select_related('usuario').iterator():
            Perfil.objects.using(alias).filter(user__username=donante.usuario.username).update(
                rut=donante.rut,
                preferencia_notificaciones=donante.preferencia_notificaciones,
            )
    for model_name, table, field in (
        ('PerfilCoordinador', 'perfil_coordinadores', 'nombre_organizacion'),
        ('PerfilTransportista', 'perfil_transportistas', 'razon_social'),
    ):
        if table in tables:
            Model = apps.get_model('Aplicacion', model_name)
            for perfil in Model.objects.using(alias).select_related('usuario').iterator():
                perfiles = Perfil.objects.using(alias).filter(user__username=perfil.usuario.username)
                perfiles.filter(models.Q(organizacion='') | models.Q(organizacion__isnull=True)).update(
                    organizacion=getattr(perfil, field),
                )

    if connection.vendor == 'mysql':
        quote = schema_editor.quote_name
        for table, column, constraint_name in (
            ('centros_acopio', 'coordinador_id', 'fk_centros_coordinador'),
            ('envios_despacho', 'transportista_id', 'fk_envios_transportista'),
        ):
            if table not in tables:
                continue
            with connection.cursor() as cursor:
                constraints = connection.introspection.get_constraints(cursor, table)
            references = [
                (name, constraint) for name, constraint in constraints.items()
                if constraint['columns'] == [column] and constraint.get('foreign_key')
            ]
            if len(references) == 1 and references[0][1]['foreign_key'] == ('usuarios', 'id'):
                continue
            for name, _ in references:
                schema_editor.execute(f'ALTER TABLE {quote(table)} DROP FOREIGN KEY {quote(name)}')
            schema_editor.execute(
                f'ALTER TABLE {quote(table)} ADD CONSTRAINT {quote(constraint_name)} '
                f'FOREIGN KEY ({quote(column)}) REFERENCES {quote("usuarios")} ({quote("id")}) '
                'ON UPDATE CASCADE'
            )

        for table in ('perfil_donantes', 'perfil_coordinadores', 'perfil_transportistas'):
            if table in tables:
                schema_editor.execute(f'DROP TABLE {quote(table)}')
    else:
        CentroAcopio = apps.get_model('Aplicacion', 'CentroAcopio')
        Usuario = apps.get_model('Aplicacion', 'Usuario')
        old_field = CentroAcopio._meta.get_field('coordinador')
        new_field = models.ForeignKey(
            Usuario,
            db_column='coordinador_id',
            limit_choices_to={'rol__nombre': 'COORDINADOR'},
            on_delete=django.db.models.deletion.PROTECT,
            related_name='centros_acopio',
            verbose_name='Coordinador Responsable',
        )
        new_field.set_attributes_from_name('coordinador')
        if 'centros_acopio' in tables:
            schema_editor.alter_field(CentroAcopio, old_field, new_field)

        for model_name, table in (
            ('PerfilDonante', 'perfil_donantes'),
            ('PerfilCoordinador', 'perfil_coordinadores'),
            ('PerfilTransportista', 'perfil_transportistas'),
        ):
            if table in tables:
                schema_editor.delete_model(apps.get_model('Aplicacion', model_name))


class Migration(migrations.Migration):
    dependencies = [
        ('Aplicacion', '0002_alter_ubicacion_options_perfil_bloqueado_hasta_and_more'),
    ]

    operations = [
        migrations.SeparateDatabaseAndState(
            database_operations=[migrations.RunPython(unificar_usuarios)],
            state_operations=[
                migrations.AlterField(
                    model_name='centroacopio',
                    name='coordinador',
                    field=models.ForeignKey(
                        db_column='coordinador_id',
                        limit_choices_to={'rol__nombre': 'COORDINADOR'},
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='centros_acopio',
                        to='Aplicacion.usuario',
                        verbose_name='Coordinador Responsable',
                    ),
                ),
                migrations.DeleteModel(name='PerfilDonante'),
                migrations.DeleteModel(name='PerfilCoordinador'),
                migrations.DeleteModel(name='PerfilTransportista'),
            ],
        ),
    ]
