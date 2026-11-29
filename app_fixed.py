import hmac
import os
import secrets
from contextlib import contextmanager
from datetime import datetime
from decimal import Decimal, InvalidOperation

import pymysql
from flask import Flask, abort, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash


def required_env(name):
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Falta configurar la variable de entorno {name}")
    return value


def required_bool_env(name):
    value = required_env(name).lower()
    if value not in {"true", "false"}:
        raise RuntimeError(f"{name} debe ser true o false")
    return value == "true"


secret_key = required_env("FLASK_SECRET_KEY")
if len(secret_key) < 32:
    raise RuntimeError("FLASK_SECRET_KEY debe tener al menos 32 caracteres")

app = Flask(__name__, template_folder="templates_fixed")
app.config.update(
    SECRET_KEY=secret_key,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=required_bool_env("SESSION_COOKIE_SECURE"),
)

try:
    db_port = int(required_env("DB_PORT"))
except ValueError as exc:
    raise RuntimeError("DB_PORT debe ser un número entero") from exc

DB = {
    "host": required_env("DB_HOST"),
    "port": db_port,
    "user": required_env("DB_USER"),
    "password": required_env("DB_PASSWORD"),
    "database": required_env("DB_NAME"),
    "cursorclass": pymysql.cursors.DictCursor,
    "autocommit": True,
}


class TransferRejected(Exception):
    """Una transferencia que no cumple las reglas del laboratorio."""


def run(sql, fetch="all", params=None):
    conn = pymysql.connect(**DB)
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            if fetch == "all":
                return cur.fetchall()
            if fetch == "one":
                return cur.fetchone()
            return None
    finally:
        conn.close()


@contextmanager
def db_transaction():
    conn = pymysql.connect(**DB)
    try:
        conn.begin()
        with conn.cursor() as cur:
            yield cur
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def logged_in():
    return "user_id" in session


def parse_date(value):
    try:
        return datetime.strptime(value, "%Y-%m-%d").strftime("%Y-%m-%d")
    except ValueError:
        return None


def csrf_token():
    token = session.get("_csrf_token")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": csrf_token}


@app.before_request
def protect_state_changes():
    # Todos los POST requieren un token ligado a la sesión.
    if request.method == "POST":
        submitted = request.form.get("csrf_token", "")
        expected = session.get("_csrf_token", "")
        if not expected or not hmac.compare_digest(submitted, expected):
            abort(400)


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.errorhandler(pymysql.MySQLError)
def handle_database_error(error):
    app.logger.exception("Database operation failed")
    return render_template("error.html"), 500


@app.route("/")
def index():
    return redirect(url_for("dashboard") if logged_in() else url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = run(
            "SELECT id, username, password, role FROM users WHERE username=%s",
            "one",
            (username,),
        )
        if user:
            stored_password = user["password"]
            try:
                password_valid = check_password_hash(stored_password, password)
            except (TypeError, ValueError):
                password_valid = hmac.compare_digest(stored_password, password)
                if password_valid:
                    # Migra las contraseñas de demostración en texto plano al iniciar sesión.
                    run(
                        "UPDATE users SET password=%s WHERE id=%s",
                        "none",
                        (generate_password_hash(password), user["id"]),
                    )
            if password_valid:
                session.clear()
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                session["role"] = user["role"]
                return redirect(url_for("dashboard"))
        error = "Credenciales inválidas"
    return render_template("login.html", error=error)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()
        rfc = request.form.get("rfc", "").strip()

        if not username or not full_name or len(username) > 50 or len(full_name) > 100:
            error = "Revisa el usuario y el nombre; son obligatorios y tienen límite de longitud"
        elif len(password) < 12 or len(password) > 256:
            error = "La contraseña debe tener entre 12 y 256 caracteres"
        else:
            try:
                with db_transaction() as cur:
                    cur.execute(
                        "INSERT INTO users "
                        "(username, password, full_name, email, phone, rfc, role) "
                        "VALUES (%s, %s, %s, %s, %s, %s, 'cliente')",
                        (
                            username,
                            generate_password_hash(password),
                            full_name,
                            email,
                            phone,
                            rfc,
                        ),
                    )
                    user_id = cur.lastrowid
                    account_number = f"{user_id:04d}-0001"
                    cur.execute(
                        "INSERT INTO accounts (user_id, account_number, balance) "
                        "VALUES (%s, %s, %s)",
                        (user_id, account_number, Decimal("5000.00")),
                    )
                    account_id = cur.lastrowid
                    cur.execute(
                        "INSERT INTO transactions (account_id, concept, amount) "
                        "VALUES (%s, %s, %s)",
                        (account_id, "Depósito inicial", Decimal("5000.00")),
                    )
                return redirect(url_for("login"))
            except pymysql.err.IntegrityError:
                error = "Ese nombre de usuario ya existe"
    return render_template("register.html", error=error)


@app.route("/dashboard")
def dashboard():
    if not logged_in():
        return redirect(url_for("login"))
    user_id = session["user_id"]
    accounts = run(
        "SELECT * FROM accounts WHERE user_id=%s",
        "all",
        (user_id,),
    )
    totals = run(
        "SELECT COALESCE(SUM(CASE WHEN t.amount>0 THEN t.amount END),0) AS ingresos, "
        "COALESCE(SUM(CASE WHEN t.amount<0 THEN -t.amount END),0) AS gastos "
        "FROM transactions t JOIN accounts a ON a.id=t.account_id "
        "WHERE a.user_id=%s",
        "one",
        (user_id,),
    )
    monthly = run(
        "SELECT DATE_FORMAT(t.created_at,'%%Y-%%m') AS mes, "
        "COALESCE(SUM(CASE WHEN t.amount>0 THEN t.amount END),0) AS ingresos, "
        "COALESCE(SUM(CASE WHEN t.amount<0 THEN -t.amount END),0) AS gastos "
        "FROM transactions t JOIN accounts a ON a.id=t.account_id "
        "WHERE a.user_id=%s GROUP BY mes ORDER BY mes",
        "all",
        (user_id,),
    )
    chart = {
        "ingresos": float(totals["ingresos"]),
        "gastos": float(totals["gastos"]),
        "meses": [month["mes"] for month in monthly],
        "ingresos_mes": [float(month["ingresos"]) for month in monthly],
        "gastos_mes": [float(month["gastos"]) for month in monthly],
    }
    return render_template("dashboard.html", accounts=accounts, totals=totals, chart=chart)


@app.route("/account/<int:account_id>")
def account(account_id):
    if not logged_in():
        return redirect(url_for("login"))
    # La propiedad se comprueba en la consulta para evitar IDOR.
    acc = run(
        "SELECT * FROM accounts WHERE id=%s AND user_id=%s",
        "one",
        (account_id, session["user_id"]),
    )
    if not acc:
        abort(404)
    owner = run(
        "SELECT full_name FROM users WHERE id=%s",
        "one",
        (session["user_id"],),
    )

    q = request.args.get("q", "").strip()
    tipo = request.args.get("tipo", "")
    desde = parse_date(request.args.get("desde", ""))
    hasta = parse_date(request.args.get("hasta", ""))
    sql = "SELECT * FROM transactions WHERE account_id=%s"
    params = [account_id]
    if q:
        sql += " AND concept LIKE %s"
        params.append(f"%{q}%")
    if tipo == "ingreso":
        sql += " AND amount>0"
    elif tipo == "gasto":
        sql += " AND amount<0"
    if desde:
        sql += " AND created_at>=%s"
        params.append(desde + " 00:00:00")
    if hasta:
        sql += " AND created_at<=%s"
        params.append(hasta + " 23:59:59")
    sql += " ORDER BY created_at DESC"
    txs = run(sql, "all", tuple(params))

    ingresos = sum(tx["amount"] for tx in txs if tx["amount"] > 0)
    gastos = -sum(tx["amount"] for tx in txs if tx["amount"] < 0)
    filtros = {"q": q, "tipo": tipo, "desde": desde or "", "hasta": hasta or ""}
    return render_template(
        "account.html",
        acc=acc,
        txs=txs,
        owner=owner,
        ingresos=ingresos,
        gastos=gastos,
        filtros=filtros,
    )


@app.route("/profile/<int:user_id>")
def profile(user_id):
    if not logged_in():
        return redirect(url_for("login"))
    if user_id != session["user_id"]:
        abort(404)
    user = run(
        "SELECT id, username, full_name, email, phone, rfc, role "
        "FROM users WHERE id=%s",
        "one",
        (user_id,),
    )
    if not user:
        abort(404)
    return render_template("profile.html", user=user)


@app.route("/search")
def search():
    if not logged_in():
        return redirect(url_for("login"))
    user_id = session["user_id"]
    q = request.args.get("q", "")
    tipo = request.args.get("tipo", "")
    desde = parse_date(request.args.get("desde", ""))
    hasta = parse_date(request.args.get("hasta", ""))

    sql = (
        "SELECT t.created_at, t.concept, t.amount, a.account_number "
        "FROM transactions t JOIN accounts a ON a.id=t.account_id "
        "WHERE a.user_id=%s"
    )
    params = [user_id]
    if q:
        sql += " AND t.concept LIKE %s"
        params.append(f"%{q}%")
    if tipo == "ingreso":
        sql += " AND t.amount>0"
    elif tipo == "gasto":
        sql += " AND t.amount<0"
    if desde:
        sql += " AND t.created_at>=%s"
        params.append(desde + " 00:00:00")
    if hasta:
        sql += " AND t.created_at<=%s"
        params.append(hasta + " 23:59:59")
    sql += " ORDER BY t.created_at DESC"

    results = run(sql, "all", tuple(params))
    total = run(
        "SELECT COALESCE(SUM(balance),0) AS total FROM accounts WHERE user_id=%s",
        "one",
        (user_id,),
    )
    filtros = {"q": q, "tipo": tipo, "desde": desde or "", "hasta": hasta or ""}
    return render_template(
        "search.html",
        q=q,
        results=results,
        total=total["total"],
        filtros=filtros,
    )


@app.route("/transfer", methods=["GET", "POST"])
def transfer():
    if not logged_in():
        return redirect(url_for("login"))
    error = None
    msg = None
    if request.method == "POST":
        try:
            source_id = int(request.form.get("from_account", ""))
            amount = Decimal(request.form.get("amount", ""))
        except (InvalidOperation, ValueError):
            error = "Cuenta o monto inválido"
        else:
            destination_number = request.form.get("to_account", "").strip()
            concept = request.form.get("concept", "Transferencia").strip()
            if (
                source_id <= 0
                or not amount.is_finite()
                or amount <= 0
                or amount.as_tuple().exponent < -2
                or amount > Decimal("9999999999.99")
                or not destination_number
                or len(destination_number) > 20
                or not concept
                or len(concept) > 100
            ):
                error = "Revisa la cuenta, el monto positivo y el concepto"
            else:
                try:
                    with db_transaction() as cur:
                        cur.execute(
                            "SELECT id FROM accounts WHERE account_number=%s",
                            (destination_number,),
                        )
                        destinations = cur.fetchall()
                        if len(destinations) != 1:
                            raise TransferRejected("La cuenta destino no es válida")
                        destination_id = destinations[0]["id"]
                        if source_id == destination_id:
                            raise TransferRejected("No puedes transferir a la misma cuenta")

                        # Bloquea ambas filas en orden estable y valida origen y saldo.
                        account_ids = sorted((source_id, destination_id))
                        cur.execute(
                            "SELECT id, user_id, balance FROM accounts "
                            "WHERE id IN (%s, %s) ORDER BY id FOR UPDATE",
                            tuple(account_ids),
                        )
                        locked = {row["id"]: row for row in cur.fetchall()}
                        source = locked.get(source_id)
                        destination = locked.get(destination_id)
                        if (
                            source is None
                            or destination is None
                            or source["user_id"] != session["user_id"]
                        ):
                            raise TransferRejected("No se pudo completar la transferencia")
                        if source["balance"] < amount:
                            raise TransferRejected("Saldo insuficiente")

                        cur.execute(
                            "UPDATE accounts SET balance=balance-%s WHERE id=%s",
                            (amount, source_id),
                        )
                        cur.execute(
                            "UPDATE accounts SET balance=balance+%s WHERE id=%s",
                            (amount, destination_id),
                        )
                        cur.execute(
                            "INSERT INTO transactions (account_id, concept, amount) "
                            "VALUES (%s, %s, %s)",
                            (source_id, concept, -amount),
                        )
                        cur.execute(
                            "INSERT INTO transactions (account_id, concept, amount) "
                            "VALUES (%s, %s, %s)",
                            (destination_id, "Transferencia recibida", amount),
                        )
                    msg = "Transferencia realizada"
                except TransferRejected as exc:
                    error = str(exc)

    accounts = run(
        "SELECT * FROM accounts WHERE user_id=%s",
        "all",
        (session["user_id"],),
    )
    return render_template("transfer.html", accounts=accounts, msg=msg, error=error)


@app.route("/support", methods=["GET", "POST"])
def support():
    if not logged_in():
        return redirect(url_for("login"))
    if request.method == "POST":
        message = request.form.get("message", "").strip()
        if message:
            run(
                "INSERT INTO comments (user_id, message) VALUES (%s, %s)",
                "none",
                (session["user_id"], message),
            )
    comments = run(
        "SELECT c.message, c.created_at, u.username FROM comments c "
        "JOIN users u ON u.id=c.user_id ORDER BY c.created_at DESC",
        "all",
    )
    return render_template("support.html", comments=comments)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
