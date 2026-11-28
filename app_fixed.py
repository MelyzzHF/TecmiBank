import os
from datetime import datetime
from flask import Flask, request, session, redirect, url_for, render_template, abort
import pymysql

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "clave-insegura-123")

DB = dict(
    host="127.0.0.1",
    user="root",
    password=os.environ.get("DB_PASS", "TU_CONTRASEÑA_AQUI"),
    database="tecmibank_lab",
    cursorclass=pymysql.cursors.DictCursor,
    autocommit=True,
)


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


def logged_in():
    return "user_id" in session


def parse_date(s):
    """Devuelve 'YYYY-MM-DD' si es válida, o None."""
    try:
        return datetime.strptime(s, "%Y-%m-%d").strftime("%Y-%m-%d")
    except ValueError:
        return None


@app.route("/")
def index():
    return redirect(url_for("dashboard") if logged_in() else url_for("login"))


# CORREGIDO: SQL Injection mitigado con consulta parametrizada
@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        sql = "SELECT * FROM users WHERE username=%s AND password=%s"
        try:
            user = run(sql, "one", (u, p))
        except Exception:
            return render_template("login.html", error="Error interno de autenticación")
        if user:
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            return redirect(url_for("dashboard"))
        error = "Credenciales inválidas"
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        username  = request.form.get("username", "").strip()
        password  = request.form.get("password", "")
        full_name = request.form.get("full_name", "").strip()
        email     = request.form.get("email", "").strip()
        phone     = request.form.get("phone", "").strip()
        rfc       = request.form.get("rfc", "").strip()

        if not username or not password or not full_name:
            error = "Usuario, contraseña y nombre son obligatorios"
        else:
            try:
                run("INSERT INTO users (username, password, full_name, email, phone, rfc, role) "
                    "VALUES (%s, %s, %s, %s, %s, %s, 'cliente')",
                    "none", (username, password, full_name, email, phone, rfc))
                user = run("SELECT id FROM users WHERE username=%s", "one", (username,))
                run("INSERT INTO accounts (user_id, account_number, balance) VALUES (%s, %s, %s)",
                    "none", (user["id"], f"{user['id']:04d}-0001", 5000.00))
                acc = run("SELECT id FROM accounts WHERE user_id=%s", "one", (user["id"],))
                run("INSERT INTO transactions (account_id, concept, amount) VALUES (%s, %s, %s)",
                    "none", (acc["id"], "Depósito inicial", 5000.00))
                return redirect(url_for("login"))
            except pymysql.err.IntegrityError:
                error = "Ese nombre de usuario ya existe"
    return render_template("register.html", error=error)


@app.route("/dashboard")
def dashboard():
    if not logged_in():
        return redirect(url_for("login"))
    uid = session["user_id"]
    accounts = run(f"SELECT * FROM accounts WHERE user_id={uid}")

    totals = run(
        "SELECT COALESCE(SUM(CASE WHEN t.amount>0 THEN t.amount END),0) AS ingresos, "
        "COALESCE(SUM(CASE WHEN t.amount<0 THEN -t.amount END),0) AS gastos "
        "FROM transactions t JOIN accounts a ON a.id=t.account_id WHERE a.user_id=%s",
        "one", (uid,))

    monthly = run(
        "SELECT DATE_FORMAT(t.created_at,'%%Y-%%m') AS mes, "
        "COALESCE(SUM(CASE WHEN t.amount>0 THEN t.amount END),0) AS ingresos, "
        "COALESCE(SUM(CASE WHEN t.amount<0 THEN -t.amount END),0) AS gastos "
        "FROM transactions t JOIN accounts a ON a.id=t.account_id "
        "WHERE a.user_id=%s GROUP BY mes ORDER BY mes",
        "all", (uid,))

    chart = {
        "ingresos": float(totals["ingresos"]),
        "gastos": float(totals["gastos"]),
        "meses": [m["mes"] for m in monthly],
        "ingresos_mes": [float(m["ingresos"]) for m in monthly],
        "gastos_mes": [float(m["gastos"]) for m in monthly],
    }
    return render_template("dashboard.html", accounts=accounts, totals=totals, chart=chart)


@app.route("/account/<int:account_id>")
def account(account_id):
    if not logged_in():
        return redirect(url_for("login"))
    acc = run(f"SELECT * FROM accounts WHERE id={account_id}", "one")
    if not acc:
        abort(404)
    owner = run(f"SELECT full_name FROM users WHERE id={acc['user_id']}", "one")

    q     = request.args.get("q", "").strip()
    tipo  = request.args.get("tipo", "")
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
    txs = run(sql, "all", params)

    ingresos = sum(t["amount"] for t in txs if t["amount"] > 0)
    gastos = -sum(t["amount"] for t in txs if t["amount"] < 0)
    filtros = {"q": q, "tipo": tipo, "desde": desde or "", "hasta": hasta or ""}
    return render_template("account.html", acc=acc, txs=txs, owner=owner,
                           ingresos=ingresos, gastos=gastos, filtros=filtros)


@app.route("/profile/<int:user_id>")
def profile(user_id):
    if not logged_in():
        return redirect(url_for("login"))
    user = run(f"SELECT * FROM users WHERE id={user_id}", "one")
    if not user:
        abort(404)
    return render_template("profile.html", user=user)


# SQLi + XSS reflejado
@app.route("/search")
def search():
    if not logged_in():
        return redirect(url_for("login"))
    uid   = session["user_id"]
    q     = request.args.get("q", "")
    tipo  = request.args.get("tipo", "")
    desde = parse_date(request.args.get("desde", ""))
    hasta = parse_date(request.args.get("hasta", ""))

    sql = ("SELECT t.created_at, t.concept, t.amount, a.account_number "
           "FROM transactions t JOIN accounts a ON a.id=t.account_id "
           f"WHERE a.user_id={uid} ")
    if q:
        sql += f"AND t.concept LIKE '%{q}%' "
    if tipo == "ingreso":
        sql += "AND t.amount>0 "
    elif tipo == "gasto":
        sql += "AND t.amount<0 "
    if desde:
        sql += f"AND t.created_at>='{desde} 00:00:00' "
    if hasta:
        sql += f"AND t.created_at<='{hasta} 23:59:59' "
    sql += "ORDER BY t.created_at DESC"

    results, error = [], None
    try:
        results = run(sql)
    except Exception as e:
        error = f"Error SQL: {e}"

    total = run(f"SELECT COALESCE(SUM(balance),0) AS total FROM accounts WHERE user_id={uid}", "one")
    filtros = {"q": q, "tipo": tipo, "desde": desde or "", "hasta": hasta or ""}
    return render_template("search.html", q=q, results=results, error=error,
                           total=total["total"], filtros=filtros)


# BOLA
@app.route("/transfer", methods=["GET", "POST"])
def transfer():
    if not logged_in():
        return redirect(url_for("login"))
    msg = None
    if request.method == "POST":
        frm = int(request.form["from_account"])
        to = request.form["to_account"]
        amount = float(request.form["amount"])
        concept = request.form.get("concept", "Transferencia")
        run(f"UPDATE accounts SET balance=balance-{amount} WHERE id={frm}", "none")
        run(f"UPDATE accounts SET balance=balance+{amount} WHERE account_number='{to}'", "none")
        run(f"INSERT INTO transactions (account_id, concept, amount) "
            f"VALUES ({frm}, '{concept}', {-amount})", "none")
        dest = run(f"SELECT id FROM accounts WHERE account_number='{to}'", "one")
        if dest:
            run(f"INSERT INTO transactions (account_id, concept, amount) "
                f"VALUES ({dest['id']}, 'Transferencia recibida', {amount})", "none")
        msg = "Transferencia realizada"
    accounts = run(f"SELECT * FROM accounts WHERE user_id={session['user_id']}")
    return render_template("transfer.html", accounts=accounts, msg=msg)


# XSS almacenado
@app.route("/support", methods=["GET", "POST"])
def support():
    if not logged_in():
        return redirect(url_for("login"))
    if request.method == "POST":
        run("INSERT INTO comments (user_id, message) VALUES (%s, %s)",
            "none", (session["user_id"], request.form.get("message", "")))
    comments = run(
        "SELECT c.message, c.created_at, u.username FROM comments c "
        "JOIN users u ON u.id=c.user_id ORDER BY c.created_at DESC"
    )
    return render_template("support.html", comments=comments)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)