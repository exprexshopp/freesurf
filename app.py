import os
import sqlite3
from datetime import datetime
from functools import wraps

from flask import (
    Flask, request, redirect, url_for, session,
    render_template, send_file, flash, abort
)
from werkzeug.security import generate_password_hash, check_password_hash

# ------------------------------------------------------------------
# Configuration
# ------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Sur Vercel le filesystem est en lecture seule → on utilise /tmp
if os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"):
    DATA_DIR = "/tmp/freesurf_data"
else:
    DATA_DIR = os.path.join(BASE_DIR, "data")

DB_PATH = os.path.join(DATA_DIR, "freesurf.db")
os.makedirs(DATA_DIR, exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-moi-en-production-!!!")

# Identifiants admin (à changer !)
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS_HASH = generate_password_hash(
    os.environ.get("ADMIN_PASS", "admin123")
)

# ------------------------------------------------------------------
# Base de données
# ------------------------------------------------------------------
def init_db():
    with sqlite3.connect(DB_PATH) as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS submissions (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                public_key  TEXT NOT NULL,
                ip_address  TEXT,
                user_agent  TEXT,
                created_at  TEXT NOT NULL
            )
        """)
        con.commit()

def get_db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

init_db()

# ------------------------------------------------------------------
# Décorateur : accès admin uniquement
# ------------------------------------------------------------------
def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return wrapper

# ------------------------------------------------------------------
# Routes publiques
# ------------------------------------------------------------------
@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")

@app.route("/submit", methods=["POST"])
def submit():
    raw = request.form.get("keys", "").strip()
    if not raw:
        return {"ok": False, "error": "Aucune clé fournie"}, 400

    # Une ligne = une clé
    lines = [l.strip() for l in raw.splitlines() if l.strip()]
    if not lines:
        return {"ok": False, "error": "Aucune clé valide"}, 400

    now = datetime.utcnow().isoformat(timespec="seconds")
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "")
    ua = request.headers.get("User-Agent", "")[:300]

    with get_db() as con:
        con.executemany(
            "INSERT INTO submissions (public_key, ip_address, user_agent, created_at) "
            "VALUES (?, ?, ?, ?)",
            [(k, ip, ua, now) for k in lines]
        )
        con.commit()

    return {"ok": True, "count": len(lines)}

# ------------------------------------------------------------------
# Authentification admin
# ------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("admin"):
        return redirect(url_for("admin"))

    if request.method == "POST":
        user = request.form.get("username", "")
        pwd  = request.form.get("password", "")
        if user == ADMIN_USER and check_password_hash(ADMIN_PASS_HASH, pwd):
            session["admin"] = True
            session.permanent = False
            return redirect(request.args.get("next") or url_for("admin"))
        flash("Identifiants invalides.", "error")

    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# ------------------------------------------------------------------
# Espace admin
# ------------------------------------------------------------------
@app.route("/admin")
@login_required
def admin():
    q = request.args.get("q", "").strip()
    with get_db() as con:
        if q:
            rows = con.execute(
                "SELECT * FROM submissions WHERE public_key LIKE ? "
                "ORDER BY id DESC", (f"%{q}%",)
            ).fetchall()
        else:
            rows = con.execute(
                "SELECT * FROM submissions ORDER BY id DESC"
            ).fetchall()
        total = con.execute("SELECT COUNT(*) FROM submissions").fetchone()[0]
        unique_keys = con.execute(
            "SELECT COUNT(DISTINCT public_key) FROM submissions"
        ).fetchone()[0]

    return render_template(
        "admin.html",
        rows=rows, total=total, unique_keys=unique_keys, q=q
    )

# ------------------------------------------------------------------
# Export .txt
# ------------------------------------------------------------------
@app.route("/admin/export")
@login_required
def export_txt():
    with get_db() as con:
        rows = con.execute(
            "SELECT * FROM submissions ORDER BY id ASC"
        ).fetchall()

    lines = [
        "==================================================",
        " EXPORT FREESURF — Liste des clés publiques",
        f" Généré le : {datetime.utcnow().isoformat(timespec='seconds')} UTC",
        f" Nombre d'enregistrements : {len(rows)}",
        "==================================================",
        ""
    ]
    for r in rows:
        lines += [
            f"ID           : {r['id']}",
            f"Clé publique : {r['public_key']}",
            f"Date         : {r['created_at']}",
            f"IP           : {r['ip_address'] or '-'}",
            f"User-Agent   : {r['user_agent'] or '-'}",
            "-" * 50,
        ]

    content = "\n".join(lines)
    filename = f"freesurf_export_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.txt"

    tmp_path = os.path.join(DATA_DIR, filename)
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(content)

    return send_file(
        tmp_path, as_attachment=True,
        download_name=filename, mimetype="text/plain"
    )

# ------------------------------------------------------------------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)