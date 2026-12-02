import json
import os
import sqlite3
from datetime import datetime, timezone
from functools import wraps

from flask import (
    Flask, request, redirect, url_for, session,
    render_template, send_file, flash
)
from werkzeug.security import generate_password_hash, check_password_hash

# ------------------------------------------------------------------
# Configuration & Compatibilité Vercel (/tmp vs local)
# ------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
IS_VERCEL = bool(os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"))
DATA_DIR = "/tmp/freesurf_data" if IS_VERCEL else os.path.join(BASE_DIR, "data")
os.makedirs(DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(DATA_DIR, "freesurf.db")

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-moi-en-production-!!!")

ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS_HASH = generate_password_hash(
    os.environ.get("ADMIN_PASS", "admin123")
)

DEFAULT_SETTINGS = {
    "site_name": "FreeSurf.online",
    "group_badge_label": "Groupe",
    "theme_mode": "light",
    "counter_mode": "auto",  # "auto" (base + offset) ou "manual"
    "counter_offset": "282",
    "counter_manual_value": "282",
    "counter_suffix": "clés enregistrées",
    "hero_title": "Ajoutez votre clé NPV Tunnel",
    "hero_subtitle": (
        "Collez une ou plusieurs clés publiques ci-dessous. Chaque clé est vérifiée, "
        "puis ajoutée automatiquement à la liste de la communauté."
    ),
    "form_section_title": "Formulaire d'enregistrement",
    "form_field_label": "Vos clés publiques NPV",
    "paste_btn_label": "Coller",
    "key_length": "44",
    "enforce_key_length": "1",
    "allow_duplicates": "0",
    "key_hint": "Une clé = 44 caractères, copiée depuis « My public key »",
    "submit_btn_label": "Enregistrer ma clé",
    "security_note": (
        "Seules vos clés publiques sont demandées. "
        "Elles ne donnent accès à aucun compte."
    ),
    "guide_title": "Comment trouver ma clé ?",
    "guide_steps": (
        "Ouvrez l'application NPV Tunnel\n"
        "Touchez More dans le menu\n"
        "Touchez My public key\n"
        "Copiez la clé, puis collez-la ici (une ligne par clé si vous en avez plusieurs)"
    ),
    "community_enabled": "1",
    "community_title": "Pas encore dans la communauté ?",
    "community_subtitle": (
        "Rejoignez le groupe pour recevoir les configurations et l'assistance."
    ),
    "community_btn_label": "Rejoindre FreeSurf.online",
    "whatsapp_url": "https://chat.whatsapp.com/",
    "backup_group_url": "",
    "announcement_enabled": "0",
    "announcement_text": "",
    "footer_text": "© 2026 FreeSurf.community · Vos clés servent uniquement à la communauté."
}


# ------------------------------------------------------------------
# Base de données
# ------------------------------------------------------------------
def get_db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    with get_db() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS submissions (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                public_key  TEXT NOT NULL,
                ip_address  TEXT,
                user_agent  TEXT,
                created_at  TEXT NOT NULL
            )
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)
        for k, v in DEFAULT_SETTINGS.items():
            con.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                (k, str(v))
            )
        con.commit()


init_db()


def get_settings():
    init_db()
    settings = dict(DEFAULT_SETTINGS)
    with get_db() as con:
        rows = con.execute("SELECT key, value FROM settings").fetchall()
        for r in rows:
            settings[r["key"]] = r["value"]
    if settings.get("theme_mode") not in ("light", "dark"):
        settings["theme_mode"] = "light"
    return settings


def save_settings(updates: dict):
    init_db()
    with get_db() as con:
        for k, v in updates.items():
            if k in DEFAULT_SETTINGS:
                con.execute(
                    "INSERT INTO settings (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (k, str(v))
                )
        con.commit()


def compute_displayed_count(settings, db_count):
    mode = settings.get("counter_mode", "auto")
    if mode == "manual":
        try:
            return int(settings.get("counter_manual_value", "0"))
        except ValueError:
            return db_count
    try:
        offset = int(settings.get("counter_offset", "0"))
    except ValueError:
        offset = 0
    return db_count + offset


def utc_now_iso(timespec="seconds"):
    return datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec=timespec)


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
    settings = get_settings()
    with get_db() as con:
        db_count = con.execute("SELECT COUNT(*) FROM submissions").fetchone()[0]
    displayed_count = compute_displayed_count(settings, db_count)
    steps = [
        line.strip()
        for line in settings.get("guide_steps", "").splitlines()
        if line.strip()
    ]
    return render_template(
        "index.html",
        s=settings,
        displayed_count=displayed_count,
        steps=steps
    )


@app.route("/submit", methods=["POST"])
def submit():
    settings = get_settings()
    raw = request.form.get("keys", "").strip()
    if not raw:
        return {"ok": False, "error": "Aucune clé fournie."}, 400

    lines = [line.strip() for line in raw.splitlines() if line.strip()]
    if not lines:
        return {"ok": False, "error": "Aucune clé valide détectée."}, 400

    try:
        expected_len = int(settings.get("key_length", "44"))
    except ValueError:
        expected_len = 44

    enforce_len = settings.get("enforce_key_length", "1") == "1"
    allow_duplicates = settings.get("allow_duplicates", "0") == "1"

    valid_keys = []
    invalid_keys = []
    for k in lines:
        if enforce_len and expected_len > 0 and len(k) != expected_len:
            invalid_keys.append(k)
        else:
            valid_keys.append(k)

    if not valid_keys:
        return {
            "ok": False,
            "error": (
                f"Aucune clé valide : chaque clé doit contenir "
                f"exactement {expected_len} caractères."
            )
        }, 400

    now = utc_now_iso(timespec="seconds")
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "")
    ua = request.headers.get("User-Agent", "")[:300]

    inserted = 0
    skipped_duplicates = 0

    with get_db() as con:
        for k in valid_keys:
            if not allow_duplicates:
                exists = con.execute(
                    "SELECT 1 FROM submissions WHERE public_key = ? LIMIT 1",
                    (k,)
                ).fetchone()
                if exists:
                    skipped_duplicates += 1
                    continue
            con.execute(
                "INSERT INTO submissions (public_key, ip_address, user_agent, created_at) "
                "VALUES (?, ?, ?, ?)",
                (k, ip, ua, now)
            )
            inserted += 1
        con.commit()
        db_count = con.execute("SELECT COUNT(*) FROM submissions").fetchone()[0]

    displayed_count = compute_displayed_count(settings, db_count)
    return {
        "ok": True,
        "count": inserted,
        "skipped_duplicates": skipped_duplicates,
        "invalid_count": len(invalid_keys),
        "displayed_count": displayed_count
    }


# ------------------------------------------------------------------
# Authentification admin
# ------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("admin"):
        return redirect(url_for("admin"))

    if request.method == "POST":
        user = request.form.get("username", "")
        pwd = request.form.get("password", "")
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
# Espace admin : Clés + Configuration du portail
# ------------------------------------------------------------------
@app.route("/admin", methods=["GET"])
@login_required
def admin():
    q = request.args.get("q", "").strip()
    tab = request.args.get("tab", "config").strip()
    settings = get_settings()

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

    displayed_count = compute_displayed_count(settings, total)
    return render_template(
        "admin.html",
        rows=rows,
        total=total,
        unique_keys=unique_keys,
        displayed_count=displayed_count,
        q=q,
        tab=tab,
        s=settings,
        is_vercel=IS_VERCEL
    )


@app.route("/admin/settings", methods=["POST"])
@login_required
def update_settings():
    theme_val = request.form.get("theme_mode", "light").strip()
    if theme_val not in ("light", "dark"):
        theme_val = "light"

    updates = {
        "site_name": request.form.get("site_name", "FreeSurf.online").strip() or "FreeSurf.online",
        "group_badge_label": request.form.get("group_badge_label", "Groupe").strip(),
        "theme_mode": theme_val,
        "counter_mode": request.form.get("counter_mode", "auto").strip(),
        "counter_offset": request.form.get("counter_offset", "0").strip() or "0",
        "counter_manual_value": request.form.get("counter_manual_value", "282").strip() or "0",
        "counter_suffix": request.form.get("counter_suffix", "clés enregistrées").strip(),
        "hero_title": request.form.get("hero_title", "").strip(),
        "hero_subtitle": request.form.get("hero_subtitle", "").strip(),
        "form_section_title": request.form.get("form_section_title", "").strip(),
        "form_field_label": request.form.get("form_field_label", "").strip(),
        "paste_btn_label": request.form.get("paste_btn_label", "Coller").strip(),
        "key_length": request.form.get("key_length", "44").strip() or "44",
        "enforce_key_length": "1" if request.form.get("enforce_key_length") else "0",
        "allow_duplicates": "1" if request.form.get("allow_duplicates") else "0",
        "key_hint": request.form.get("key_hint", "").strip(),
        "submit_btn_label": request.form.get("submit_btn_label", "Enregistrer ma clé").strip(),
        "security_note": request.form.get("security_note", "").strip(),
        "guide_title": request.form.get("guide_title", "").strip(),
        "guide_steps": request.form.get("guide_steps", "").strip(),
        "community_enabled": "1" if request.form.get("community_enabled") else "0",
        "community_title": request.form.get("community_title", "").strip(),
        "community_subtitle": request.form.get("community_subtitle", "").strip(),
        "community_btn_label": request.form.get("community_btn_label", "").strip(),
        "whatsapp_url": request.form.get("whatsapp_url", "").strip(),
        "backup_group_url": request.form.get("backup_group_url", "").strip(),
        "announcement_enabled": "1" if request.form.get("announcement_enabled") else "0",
        "announcement_text": request.form.get("announcement_text", "").strip(),
        "footer_text": request.form.get("footer_text", "").strip(),
    }
    save_settings(updates)
    flash("Configuration enregistrée et appliquée au portail.", "success")
    return redirect(url_for("admin", tab="config"))


@app.route("/admin/settings/reset", methods=["POST"])
@login_required
def reset_settings():
    save_settings(DEFAULT_SETTINGS)
    flash("Paramètres par défaut restaurés.", "success")
    return redirect(url_for("admin", tab="config"))


@app.route("/admin/delete/<int:key_id>", methods=["POST"])
@login_required
def delete_key(key_id):
    with get_db() as con:
        con.execute("DELETE FROM submissions WHERE id = ?", (key_id,))
        con.commit()
    flash("Clé supprimée.", "success")
    return redirect(url_for("admin", tab="keys"))


# ------------------------------------------------------------------
# Export .txt & Backup JSON config
# ------------------------------------------------------------------
@app.route("/admin/export")
@login_required
def export_txt():
    with get_db() as con:
        rows = con.execute(
            "SELECT * FROM submissions ORDER BY id ASC"
        ).fetchall()

    now_utc = datetime.now(timezone.utc).replace(tzinfo=None)
    lines = [
        "=" * 50,
        "EXPORT FREESURF - Liste des clés publiques",
        f"Généré le : {now_utc.isoformat(timespec='seconds')} UTC",
        f"Nombre d'enregistrements : {len(rows)}",
        "=" * 50,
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
    filename = f"freesurf_export_{now_utc.strftime('%Y%m%d_%H%M%S')}.txt"
    tmp_path = os.path.join(DATA_DIR, filename)
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(content)

    return send_file(
        tmp_path, as_attachment=True,
        download_name=filename, mimetype="text/plain"
    )


@app.route("/admin/export-config")
@login_required
def export_config():
    settings = get_settings()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"freesurf_config_{stamp}.json"
    tmp_path = os.path.join(DATA_DIR, filename)
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(settings, f, ensure_ascii=False, indent=2)
    return send_file(
        tmp_path, as_attachment=True,
        download_name=filename, mimetype="application/json"
    )


# ------------------------------------------------------------------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
