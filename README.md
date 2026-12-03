# Document Protection System

Protects confidential documents with **encryption at rest** and **access control**.

## Run
```powershell
pip install -r requirements.txt
python app.py          # http://127.0.0.1:5001
python -m pytest -q tests
```
Optional: `DOCS_MASTER_PASSPHRASE=...` derives the master key with scrypt instead of using `keys/master.key`.

## Encryption (`crypto.py`)
Envelope encryption, AES-256-GCM:
1. Each upload gets a fresh random 256-bit **data key (DEK)**; the file is encrypted with it.
2. The DEK is encrypted ("wrapped") by the **master key** and stored in the DB; the master key never enters the DB.
3. The document ID is authenticated data (AAD): ciphertext can't be moved to another document, and any
   changed byte fails decryption (integrity). A SHA-256 of the plaintext is also checked on every read.
4. Deleting a document destroys its wrapped key + ciphertext (crypto-shredding).

The detail page shows the first bytes actually stored on disk, proving the file is ciphertext.

## Access control (`access.py`)
* Classification levels: Public < Internal < Confidential < Top Secret; users have a clearance.
* **No read up**: clearance must be >= document level - checked at share time and again on every access.
* Owner has full access; others need an active **share** (`view` or `download`, optional expiry, revocable).
* **Admins manage users and see the audit log but cannot read others' documents** (separation of duties).
* `view` = inline preview for safe types only (txt/png/jpg/pdf); everything else needs `download`.

## Other security features
scrypt password hashes - account lockout after 5 failures (5 min) - CSRF tokens - 16 MB upload cap -
sanitised filenames - `nosniff`/CSP/no-store headers - **hash-chained audit log** (each entry's hash covers the
previous one; the admin page shows VERIFIED/BROKEN) - every allow *and* deny is logged.

## Demo script
1. Register `admin1` (first = admin), `alice`, `bob`. 2. Admin raises Alice to Confidential; Alice uploads a Confidential file.
3. Bob can't open it (not shared) - neither can the admin. 4. Admin raises Bob's clearance to Confidential;
Alice shares with `view`; Bob can preview but not download. 5. Alice revokes -> Bob denied.
6. Flip a byte in `storage/<id>.enc` -> download fails with an integrity error. 7. Check the Audit log.

## Limitations
Master key sits on the same machine (use a KMS/HSM in production); files are decrypted in memory
(16 MB cap); no 2FA; serve over HTTPS; SQLite is single-node.
