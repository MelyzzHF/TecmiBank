# TecmiBank - versión corregida

Esta versión usa `app_fixed.py`, plantillas separadas y una base de datos nueva para
no alterar el laboratorio vulnerable (`app.py`, `templates/` y `schema.sql`).
No cargues `schema.sql`: elimina y vuelve a crear las tablas del laboratorio.

## Preparar una base aislada

Desde la carpeta del proyecto, crea el esquema nuevo:

```bash
sudo mysql < schema_fixed.sql
```

La cuenta de la aplicación necesita permisos sobre `tecmibank_secure`. Créala en
MySQL si aún no existe y concede permisos únicamente sobre esa base:

```sql
CREATE USER 'tecmibank_secure_app'@'127.0.0.1' IDENTIFIED BY 'UNA_CONTRASENA_NUEVA';
GRANT SELECT, INSERT, UPDATE, DELETE ON tecmibank_secure.* TO 'tecmibank_secure_app'@'127.0.0.1';
```

## Configuración y ejecución

Activa el entorno virtual existente y configura las variables. Genera una clave
aleatoria para Flask; para desarrollo local por HTTP, la cookie segura debe ser
`false`. En producción con HTTPS, cámbiala a `true`.

```bash
source .venv/bin/activate
export FLASK_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export SESSION_COOKIE_SECURE=false
export DB_HOST=127.0.0.1
export DB_PORT=3307
export DB_NAME=tecmibank_secure
export DB_USER=tecmibank_secure_app
read -rsp "Contraseña de MySQL: " DB_PASSWORD; echo
export DB_PASSWORD
python app_fixed.py
```

La aplicación escucha en `http://127.0.0.1:5001`, separada del laboratorio en el
puerto 5000. Registra una cuenta nueva desde la pantalla de registro. Las
contraseñas nuevas se guardan como hashes; la columna es `VARCHAR(255)`.

## Pruebas focalizadas

```bash
python -m unittest discover -s tests -v
```
