"""Document Protection System - Flask app.  Run: python app.py -> http://127.0.0.1:5001"""
import hmac, io, mimetypes, os, secrets, uuid
from datetime import datetime, timedelta
from functools import wraps

from flask import (Flask, abort, flash, redirect, render_template, request, send_file,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

import access, crypto, db

BASE = os.path.dirname(os.path.abspath(__file__))
STORAGE = os.environ.get("DOCS_STORAGE", os.path.join(BASE, "storage"))
INLINE_OK = {"text/plain", "image/png", "image/jpeg", "application/pdf"}
MAX_FAILS, LOCK_MIN = 5, 5

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(MAX_CONTENT_LENGTH=16 * 1024 * 1024, SESSION_COOKIE_NAME="securevault_session", SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Lax")
os.makedirs(STORAGE, exist_ok=True)
db.init()


@app.before_request
def csrf_protect():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and not hmac.compare_digest(request.form.get("csrf", ""), session["csrf"]):
        abort(400, "Bad CSRF token")


@app.after_request
def headers(r):
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Cache-Control"] = "no-store"
    r.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'"
    return r


def me():
    uid = session.get("uid")
    if not uid:
        return None
    with db.connect() as c:
        return c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


@app.template_filter("filesize")
def filesize(n):
    return f"{n} B" if n < 1024 else f"{n / 1024:.1f} KB" if n < 1024 ** 2 else f"{n / 1024 ** 2:.1f} MB"


@app.template_filter("nice_ts")
def nice_ts(t):
    return (t or "").replace("T", " ")


@app.context_processor
def inject():
    return dict(csrf=session.get("csrf", ""), user=me(), LEVELS=access.LEVELS)


def login_required(admin=False):
    def deco(f):
        @wraps(f)
        def w(*a, **k):
            u = me()
            if not u:
                return redirect(url_for("login"))
            if admin and u["role"] != "admin":
                abort(403)
            return f(*a, u, **k)
        return w
    return deco


def ip():
    return request.remote_addr or ""


def load_doc(c, doc_id):
    d = c.execute("SELECT * FROM documents WHERE id=? AND deleted=0", (doc_id,)).fetchone()
    if not d:
        abort(404)
    return d


def authorize(c, u, d, action):
    sh = c.execute("SELECT * FROM shares WHERE doc_id=? AND user_id=?", (d["id"], u["id"])).fetchone()
    ok, why = access.decide(u, d, sh, action)
    db.log(c, u["username"], action, d["id"], ip(), ok, why)
    if not ok:
        c.commit()
        abort(403, f"Access denied: {why}")


# ---------------- auth ----------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name, pw = request.form.get("username", "").strip(), request.form.get("password", "")
        if not name.isalnum() or len(pw) < 8:
            flash("Username must be alphanumeric and password 8+ characters.")
        else:
            with db.connect() as c:
                first = c.execute("SELECT COUNT(*) n FROM users").fetchone()["n"] == 0
                try:
                    c.execute("INSERT INTO users(username,pw_hash,role,clearance) VALUES(?,?,?,?)",
                              (name, generate_password_hash(pw), "admin" if first else "employee", 3 if first else 1))
                except Exception:
                    flash("Username taken.")
                    return render_template("register.html")
                db.log(c, name, "register", None, ip(), True, "first user = admin" if first else "")
            flash("Registered. Please log in.")
            return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        name, pw = request.form.get("username", ""), request.form.get("password", "")
        with db.connect() as c:
            u = c.execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()
            if u and u["locked_until"] and datetime.fromisoformat(u["locked_until"]) > datetime.now():
                db.log(c, name, "login", None, ip(), False, "account temporarily locked")
                flash("Account temporarily locked. Try later.")
            elif u and check_password_hash(u["pw_hash"], pw):
                c.execute("UPDATE users SET fails=0, locked_until=NULL WHERE id=?", (u["id"],))
                db.log(c, name, "login", None, ip(), True)
                session.clear()
                session["uid"] = u["id"]
                return redirect(url_for("index"))
            else:
                if u:
                    fails = u["fails"] + 1
                    until = (datetime.now() + timedelta(minutes=LOCK_MIN)).isoformat() if fails >= MAX_FAILS else None
                    c.execute("UPDATE users SET fails=?, locked_until=? WHERE id=?",
                              (0 if until else fails, until, u["id"]))
                db.log(c, name, "login", None, ip(), False, "bad credentials")
                flash("Invalid username or password.")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------------- documents ----------------
@app.route("/")
@login_required()
def index(u):
    with db.connect() as c:
        mine = c.execute("SELECT * FROM documents WHERE owner_id=? AND deleted=0 ORDER BY created DESC", (u["id"],)).fetchall()
        shared = c.execute("""SELECT d.*, s.permission, s.expires, o.username owner FROM shares s
            JOIN documents d ON d.id=s.doc_id JOIN users o ON o.id=d.owner_id
            WHERE s.user_id=? AND s.revoked=0 AND d.deleted=0 AND (s.expires IS NULL OR s.expires>?)""",
                           (u["id"], datetime.now().isoformat())).fetchall()
    return render_template("index.html", mine=mine, shared=shared)


@app.route("/upload", methods=["GET", "POST"])
@login_required()
def upload(u):
    if request.method == "POST":
        f = request.files.get("file")
        level = int(request.form.get("classification", 1))
        if not f or not f.filename or not 0 <= level <= u["clearance"]:
            flash("Choose a file and a classification up to your own clearance.")
            return render_template("upload.html")
        data = f.read()
        doc_id = str(uuid.uuid4())
        blob, wrapped = crypto.encrypt(data, doc_id)
        with open(os.path.join(STORAGE, doc_id + ".enc"), "wb") as out:
            out.write(blob)
        name = secure_filename(f.filename) or "file"
        with db.connect() as c:
            c.execute("INSERT INTO documents VALUES(?,?,?,?,?,?,?,?,?,0)",
                      (doc_id, u["id"], name, mimetypes.guess_type(name)[0] or "application/octet-stream",
                       len(data), level, crypto.sha256(data), wrapped, datetime.now().isoformat(timespec="seconds")))
            db.log(c, u["username"], "upload", doc_id, ip(), True, f"{name} [{access.LEVELS[level]}]")
        flash("Encrypted and stored.")
        return redirect(url_for("detail", doc_id=doc_id))
    return render_template("upload.html")


@app.route("/doc/<doc_id>")
@login_required()
def detail(u, doc_id):
    with db.connect() as c:
        d = load_doc(c, doc_id)
        authorize(c, u, d, "view")
        shares = peek = None
        if d["owner_id"] == u["id"]:
            shares = c.execute("SELECT s.*, x.username FROM shares s JOIN users x ON x.id=s.user_id WHERE doc_id=?", (doc_id,)).fetchall()
            with open(os.path.join(STORAGE, doc_id + ".enc"), "rb") as fh:
                peek = fh.read(48).hex(" ")
    return render_template("detail.html", d=d, shares=shares, peek=peek, inline_ok=d["mime"] in INLINE_OK)


def serve(u, doc_id, action):
    with db.connect() as c:
        d = load_doc(c, doc_id)
        authorize(c, u, d, action)
        if action == "view" and d["mime"] not in INLINE_OK:
            abort(403, "No inline preview for this file type; ask the owner for download permission.")
        try:
            with open(os.path.join(STORAGE, doc_id + ".enc"), "rb") as fh:
                plain = crypto.decrypt(fh.read(), d["wrapped_key"], doc_id)
            if crypto.sha256(plain) != d["sha256"]:
                raise crypto.IntegrityError("hash mismatch")
        except (crypto.IntegrityError, FileNotFoundError) as e:
            db.log(c, u["username"], "integrity-failure", doc_id, ip(), False, str(e))
            c.commit()
            abort(500, "Integrity check failed - the stored document has been modified or is missing.")
        db.log(c, u["username"], action + "-served", doc_id, ip(), True)
    return send_file(io.BytesIO(plain), mimetype=d["mime"] if action == "view" else "application/octet-stream",
                     as_attachment=(action == "download"), download_name=d["name"])


@app.route("/doc/<doc_id>/view")
@login_required()
def view(u, doc_id):
    return serve(u, doc_id, "view")


@app.route("/doc/<doc_id>/download")
@login_required()
def download(u, doc_id):
    return serve(u, doc_id, "download")


@app.route("/doc/<doc_id>/share", methods=["POST"])
@login_required()
def share(u, doc_id):
    with db.connect() as c:
        d = load_doc(c, doc_id)
        authorize(c, u, d, "share")
        target = c.execute("SELECT * FROM users WHERE username=?", (request.form.get("username", ""),)).fetchone()
        perm = request.form.get("permission")
        days = request.form.get("days", "")
        if not target or target["id"] == u["id"] or perm not in access.PERM_RANK:
            flash("Unknown user or invalid permission.")
        elif target["clearance"] < d["classification"]:
            flash(f"{target['username']} lacks clearance for {access.LEVELS[d['classification']]} documents.")
            db.log(c, u["username"], "share-refused", doc_id, ip(), False, f"{target['username']} clearance too low")
        else:
            exp = (datetime.now() + timedelta(days=int(days))).isoformat(timespec="seconds") if days.isdigit() and int(days) > 0 else None
            c.execute("INSERT INTO shares(doc_id,user_id,permission,expires,revoked) VALUES(?,?,?,?,0) "
                      "ON CONFLICT(doc_id,user_id) DO UPDATE SET permission=excluded.permission, expires=excluded.expires, revoked=0",
                      (doc_id, target["id"], perm, exp))
            db.log(c, u["username"], "share", doc_id, ip(), True, f"{target['username']}:{perm} exp={exp}")
            flash("Shared.")
    return redirect(url_for("detail", doc_id=doc_id))


@app.route("/doc/<doc_id>/revoke/<int:share_id>", methods=["POST"])
@login_required()
def revoke(u, doc_id, share_id):
    with db.connect() as c:
        d = load_doc(c, doc_id)
        authorize(c, u, d, "share")
        c.execute("UPDATE shares SET revoked=1 WHERE id=? AND doc_id=?", (share_id, doc_id))
        db.log(c, u["username"], "revoke", doc_id, ip(), True, f"share {share_id}")
    return redirect(url_for("detail", doc_id=doc_id))


@app.route("/doc/<doc_id>/delete", methods=["POST"])
@login_required()
def delete(u, doc_id):
    with db.connect() as c:
        d = load_doc(c, doc_id)
        authorize(c, u, d, "delete")
        c.execute("UPDATE documents SET deleted=1, wrapped_key=x'' WHERE id=?", (doc_id,))  # destroying the key = crypto-shredding
        db.log(c, u["username"], "delete", doc_id, ip(), True, "key destroyed")
    try:
        os.remove(os.path.join(STORAGE, doc_id + ".enc"))
    except FileNotFoundError:
        pass
    flash("Document deleted (key destroyed and ciphertext removed).")
    return redirect(url_for("index"))


# ---------------- admin ----------------
@app.route("/admin")
@login_required(admin=True)
def admin(u):
    with db.connect() as c:
        users = c.execute("SELECT * FROM users").fetchall()
        log = c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200").fetchall()
        ok, bad = db.verify_audit(c)
    return render_template("admin.html", users=users, log=log, chain_ok=ok, bad_id=bad)


@app.route("/admin/user/<int:uid>", methods=["POST"])
@login_required(admin=True)
def set_user(u, uid):
    level, role = int(request.form.get("clearance", 1)), request.form.get("role", "employee")
    if not 0 <= level < len(access.LEVELS) or role not in ("admin", "employee"):
        abort(400)
    with db.connect() as c:
        c.execute("UPDATE users SET clearance=?, role=? WHERE id=?", (level, role, uid))
        db.log(c, u["username"], "set-user", None, ip(), True, f"user {uid}: clearance={level} role={role}")
    return redirect(url_for("admin"))


if __name__ == "__main__":
    app.run(port=int(os.environ.get("PORT", 5001)), debug=False)
