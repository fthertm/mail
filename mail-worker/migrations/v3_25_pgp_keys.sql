-- OpenPGP key store. `own` rows hold a key pair the user generated or imported:
-- the public key plus the *passphrase-protected* private key, kept only as a
-- backup so the key follows the user to another device. The Worker never sees
-- the passphrase or a usable private key; all cryptography runs in the browser.
-- `contact` rows hold the public keys of correspondents. Every statement is
-- idempotent, so re-running this file is safe and no existing row is touched.
CREATE TABLE IF NOT EXISTS pgp_key (
  key_id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES user(user_id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('own', 'contact')),
  fingerprint TEXT NOT NULL,
  emails TEXT NOT NULL DEFAULT '[]',
  public_key TEXT NOT NULL,
  private_key TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (user_id, fingerprint),
  CHECK ((kind = 'own' AND private_key != '') OR (kind = 'contact' AND private_key = ''))
);
CREATE INDEX IF NOT EXISTS idx_pgp_key_user_kind ON pgp_key(user_id, kind);
