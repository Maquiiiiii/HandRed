# HandRed

Aplicación web en Django para coordinar ayuda en emergencias y catástrofes en Chile. Permite publicar alertas activas, registrar donaciones, administrar ubicaciones y centros de acopio, y hacer seguimiento logístico de los despachos según el rol de cada usuario.

## Requisitos

- Python 3.12 o superior
- MySQL / MariaDB 10.4+ (opcionalmente puedes usar SQLite en local)

## Instalación y ejecución local

1. Instala las dependencias:

```bash
pip install -r requirements.txt
```

2. Crea tu archivo `.env` tomando como base `.env.example`:

```bash
cp .env.example .env
```

Para desarrollo local, deja `DJANGO_DEBUG=True`. Si usas MySQL o MariaDB, crea la base de datos `handred` (o importa `handredDB.sql`) y ajusta `DB_NAME`, `DB_USER`, `DB_PASSWORD` y `DB_HOST`. Si prefieres probar rápido sin MySQL, puedes poner `DB_ENGINE=sqlite`.

3. Aplica las migraciones y (si quieres datos de ejemplo) carga la demo:

```bash
python manage.py migrate
python manage.py cargar_datos_demo
```

4. Levanta el servidor:

```bash
python manage.py runserver
```

## Usuarios de prueba

Si ejecutaste `cargar_datos_demo`, se crean cuatro cuentas con la contraseña `HandRed2026!`:

- `admin_handred` (Administrador)
- `coord_valpo` (Coordinador)
- `transportista_leo` (Transportista)
- `donante_ana` (Donante)

## Ejecución con Docker

El proyecto incluye `Dockerfile` y `docker-compose.yml` para levantar Django junto a MariaDB inicializada con `handredDB.sql`:

```bash
docker compose up --build -d
```

## Pruebas

Para correr la suite de pruebas (usa SQLite en memoria por defecto si `USE_SQLITE_FOR_TESTS=True`):

```bash
python manage.py test
```
