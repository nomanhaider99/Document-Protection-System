"""Envelope encryption with AES-256-GCM.

   plaintext --AES-GCM(DEK)--> ciphertext file on disk
   DEK       --AES-GCM(master key)--> wrapped DEK stored in the database

* Every document gets its own random 256-bit Data Encryption Key (DEK).
* The DEK is itself encrypted ("wrapped") by the master key (KEK), which never touches the DB.
* The document id is bound in as Additional Authenticated Data, so a ciphertext cannot be
  swapped onto another document, and any modified byte makes decryption fail (tamper detection).

Master key: derived with scrypt from DOCS_MASTER_PASSPHRASE if set, otherwise a random key is
created in keys/master.key on first run. Protect that file (or use a passphrase / KMS in real life).
"""
import hashlib, os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

BASE = os.path.dirname(os.path.abspath(__file__))
KEY_DIR = os.environ.get("DOCS_KEY_DIR", os.path.join(BASE, "keys"))

_master: bytes | None = None


class IntegrityError(Exception):
    """Ciphertext failed authentication (wrong key or modified data)."""


def master_key() -> bytes:
    global _master
    if _master:
        return _master
    os.makedirs(KEY_DIR, exist_ok=True)
    pw = os.environ.get("DOCS_MASTER_PASSPHRASE")
    if pw:
        sp = os.path.join(KEY_DIR, "salt")
        if not os.path.exists(sp):
            with open(sp, "wb") as f:
                f.write(os.urandom(16))
        salt = open(sp, "rb").read()
        _master = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(pw.encode())
    else:
        kp = os.path.join(KEY_DIR, "master.key")
        if not os.path.exists(kp):
            with open(kp, "wb") as f:
                f.write(os.urandom(32))
        _master = open(kp, "rb").read()
    return _master


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encrypt(plaintext: bytes, doc_id: str) -> tuple[bytes, bytes]:
    """Return (file_blob, wrapped_dek)."""
    aad = doc_id.encode()
    dek = AESGCM.generate_key(bit_length=256)
    n1, n2 = os.urandom(12), os.urandom(12)
    blob = n1 + AESGCM(dek).encrypt(n1, plaintext, aad)
    wrapped = n2 + AESGCM(master_key()).encrypt(n2, dek, aad)
    return blob, wrapped


def decrypt(blob: bytes, wrapped: bytes, doc_id: str) -> bytes:
    aad = doc_id.encode()
    try:
        dek = AESGCM(master_key()).decrypt(wrapped[:12], wrapped[12:], aad)
        return AESGCM(dek).decrypt(blob[:12], blob[12:], aad)
    except InvalidTag as e:
        raise IntegrityError("Document failed integrity check (tampered or wrong key)") from e
