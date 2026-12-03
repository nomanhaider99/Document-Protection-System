import hashlib, os, sqlite3
from datetime import datetime

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DOCS_DB", os.path.join(BASE, "docs.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL,
  role TEXT DEFAULT 'employee', clearance INTEGER DEFAULT 1, fails INTEGER DEFAULT 0, locked_until TEXT);
CREATE TABLE IF NOT EXISTS documents(id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL, name TEXT, mime TEXT, size INTEGER,
  classification INTEGER, sha256 TEXT, wrapped_key BLOB, created TEXT, deleted INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS shares(id INTEGER PRIMARY KEY, doc_id TEXT, user_id INTEGER, permission TEXT,
  expires TEXT, revoked INTEGER DEFAULT 0, UNIQUE(doc_id,user_id));
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts TEXT, username TEXT, action TEXT, doc_id TEXT,
  ip TEXT, allowed INTEGER, detail TEXT, prev_hash TEXT, hash TEXT);
"""


def connect():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c


def init():
    with connect() as c:
        c.executescript(SCHEMA)


# ---- tamper-evident audit log: each row's hash covers the previous row's hash -------------
def _h(prev, ts, user, action, doc, ip, allowed, detail):
    return hashlib.sha256("|".join(map(str, (prev, ts, user, action, doc, ip, allowed, detail))).encode()).hexdigest()


def log(c, username, action, doc_id, ip, allowed, detail=""):
    row = c.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    prev = row["hash"] if row else "0" * 64
    ts = datetime.now().isoformat(timespec="seconds")
    c.execute("INSERT INTO audit(ts,username,action,doc_id,ip,allowed,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?,?)",
              (ts, username, action, doc_id, ip, int(allowed), detail, prev,
               _h(prev, ts, username, action, doc_id, ip, int(allowed), detail)))


def verify_audit(c) -> tuple[bool, int | None]:
    prev = "0" * 64
    for r in c.execute("SELECT * FROM audit ORDER BY id"):
        if r["prev_hash"] != prev or r["hash"] != _h(prev, r["ts"], r["username"], r["action"], r["doc_id"],
                                                     r["ip"], r["allowed"], r["detail"]):
            return False, r["id"]
        prev = r["hash"]
    return True, None
