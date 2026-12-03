import os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
tmp = tempfile.mkdtemp()
os.environ.update(DOCS_DB=os.path.join(tmp, "t.db"), DOCS_STORAGE=os.path.join(tmp, "st"), DOCS_KEY_DIR=os.path.join(tmp, "k"))
import io, pytest
from datetime import datetime, timedelta
import access, crypto, db
import app as A


# ---------- crypto ----------
def test_roundtrip_and_ciphertext_hides_plaintext():
    blob, wk = crypto.encrypt(b"top secret salary data", "doc1")
    assert b"salary" not in blob
    assert crypto.decrypt(blob, wk, "doc1") == b"top secret salary data"


def test_tamper_detected():
    blob, wk = crypto.encrypt(b"hello world", "doc1")
    bad = bytearray(blob); bad[-1] ^= 1
    with pytest.raises(crypto.IntegrityError):
        crypto.decrypt(bytes(bad), wk, "doc1")


def test_ciphertext_cannot_move_to_other_doc():
    blob, wk = crypto.encrypt(b"x", "doc1")
    with pytest.raises(crypto.IntegrityError):
        crypto.decrypt(blob, wk, "doc2")


def test_unique_keys_and_nonces():
    a, wa = crypto.encrypt(b"same", "d"); b, wb = crypto.encrypt(b"same", "d")
    assert a != b and wa != wb


# ---------- access rules ----------
U = lambda i, cl: {"id": i, "clearance": cl}
D = lambda cl: {"owner_id": 1, "classification": cl}
S = lambda p, exp=None, rev=0: {"permission": p, "expires": exp, "revoked": rev}


def test_access_matrix():
    assert access.decide(U(1, 2), D(2), None, "download")[0]                    # owner
    assert not access.decide(U(2, 3), D(1), None, "view")[0]                    # no share, even Top Secret
    assert access.decide(U(2, 1), D(1), S("view"), "view")[0]
    assert not access.decide(U(2, 1), D(1), S("view"), "download")[0]           # view != download
    assert access.decide(U(2, 1), D(1), S("download"), "view")[0]
    assert not access.decide(U(2, 1), D(2), S("download"), "view")[0]           # no read up
    assert not access.decide(U(2, 3), D(1), S("download", rev=1), "view")[0]    # revoked
    past = (datetime.now() - timedelta(days=1)).isoformat()
    assert not access.decide(U(2, 3), D(1), S("download", past), "view")[0]     # expired
    assert not access.decide(U(2, 3), D(1), S("download"), "share")[0]          # only owner shares


# ---------- end to end ----------
def tok(c):
    c.get("/login")
    with c.session_transaction() as s:
        return s["csrf"]


def register_login(name):
    c = A.app.test_client()
    c.post("/register", data={"csrf": tok(c), "username": name, "password": "password123"})
    c.post("/login", data={"csrf": tok(c), "username": name, "password": "password123"})
    return c


@pytest.fixture(scope="module")
def users():
    admin = register_login("admin1")                       # first user -> admin, clearance 3
    alice, bob = register_login("alice"), register_login("bob")
    admin.post("/admin/user/2", data={"csrf": tok(admin), "role": "employee", "clearance": "2"})
    return admin, alice, bob


def upload(c, level="2", data=b"Q3 budget: confidential"):
    r = c.post("/upload", data={"csrf": tok(c), "classification": level,
                                "file": (io.BytesIO(data), "budget.txt")}, content_type="multipart/form-data")
    return r.location.rsplit("/", 1)[1]


def test_end_to_end(users):
    admin, alice, bob = users
    doc = upload(alice)
    raw = open(os.path.join(os.environ["DOCS_STORAGE"], doc + ".enc"), "rb").read()
    assert b"budget" not in raw
    assert alice.get(f"/doc/{doc}/download").data == b"Q3 budget: confidential"
    assert bob.get(f"/doc/{doc}/view").status_code == 403        # not shared
    assert admin.get(f"/doc/{doc}/view").status_code == 403       # admin has no automatic access
    # bob has Internal clearance, doc is Confidential -> share refused
    alice.post(f"/doc/{doc}/share", data={"csrf": tok(alice), "username": "bob", "permission": "view"})
    assert bob.get(f"/doc/{doc}/view").status_code == 403
    # raise bob's clearance, share, then revoke
    admin.post("/admin/user/3", data={"csrf": tok(admin), "role": "employee", "clearance": "2"})
    alice.post(f"/doc/{doc}/share", data={"csrf": tok(alice), "username": "bob", "permission": "view"})
    assert bob.get(f"/doc/{doc}/view").data == b"Q3 budget: confidential"
    assert bob.get(f"/doc/{doc}/download").status_code == 403    # view only
    with db.connect() as c:
        sid = c.execute("SELECT id FROM shares").fetchone()["id"]
    alice.post(f"/doc/{doc}/revoke/{sid}", data={"csrf": tok(alice)})
    assert bob.get(f"/doc/{doc}/view").status_code == 403


def test_tampered_file_rejected_and_audit_chain(users):
    admin, alice, _ = users
    doc = upload(alice, "1", b"hello")
    p = os.path.join(os.environ["DOCS_STORAGE"], doc + ".enc")
    b = bytearray(open(p, "rb").read()); b[20] ^= 0xFF; open(p, "wb").write(bytes(b))
    assert alice.get(f"/doc/{doc}/download").status_code == 500
    with db.connect() as c:
        assert db.verify_audit(c)[0]
        c.execute("UPDATE audit SET allowed=1 WHERE allowed=0")      # attacker edits the log
        assert not db.verify_audit(c)[0]


def test_csrf_and_login_lockout():
    c = A.app.test_client()
    assert c.post("/login", data={"username": "x", "password": "y"}).status_code == 400
    register_login("carol")
    d = A.app.test_client()
    for _ in range(5):
        d.post("/login", data={"csrf": tok(d), "username": "carol", "password": "wrong"})
    d.post("/login", data={"csrf": tok(d), "username": "carol", "password": "password123"})
    assert d.get("/").status_code == 302        # still locked out despite correct password


def test_delete_destroys_key(users):
    _, alice, _ = users
    doc = upload(alice, "1", b"temp")
    alice.post(f"/doc/{doc}/delete", data={"csrf": tok(alice)})
    assert not os.path.exists(os.path.join(os.environ["DOCS_STORAGE"], doc + ".enc"))
    assert alice.get(f"/doc/{doc}/download").status_code == 404


def test_all_pages_render(users):
    admin, alice, _ = users
    doc = upload(alice, "1", b"page render")
    for c, urls in ((admin, ["/", "/upload", "/admin"]), (alice, ["/", "/upload", f"/doc/{doc}"])):
        for u in urls:
            assert c.get(u).status_code == 200, u
    assert b"VERIFIED" in admin.get("/admin").data or b"TAMPERED" in admin.get("/admin").data
    assert A.filesize(500) == "500 B" and A.filesize(2048) == "2.0 KB"
