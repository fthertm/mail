// Bounds for the OpenPGP key store. They are enforced by the service before any
// row is written, so a client cannot park arbitrary data in D1 through the
// key routes.
//
// The service never parses a key, so it cannot tell a real key from filler of the
// same size. What it can do is bound how much one account may keep, and these
// limits do that three ways: the size of one key, the total per account, and the
// number of keys. The total is what bounds the account; the others bound a row.
export const PGP_LIMITS = Object.freeze({
	// A person rarely needs more than a handful of own keys (per identity, plus
	// a retired one kept to read old mail).
	MAX_OWN_KEYS: 10,
	MAX_CONTACT_KEYS: 1000,
	// Armored sizes. A key is about 1 KiB (Curve25519) to 4 KiB (RSA-4096); 20
	// addresses make it 7 KiB. The client drops third-party certifications, the
	// one thing that made keys large in practice, before it uploads one, so 64 KiB
	// leaves room for a photo or a hundred more user IDs. The client mirrors this
	// number (`PGP_MAX_PUBLIC_KEY_CHARS` in mail-vue) to tell the user before it
	// uploads. A private key has no foreign certifications and stays as small.
	MAX_PUBLIC_KEY_CHARS: 64 * 1024,
	MAX_PRIVATE_KEY_CHARS: 64 * 1024,
	// Everything one account may keep in the store: the armored public keys, the
	// private backups and the address lists of all its rows, added up. 1000
	// contacts at a few KiB each fit with room to spare; what an account can
	// reach is this, not MAX_CONTACT_KEYS * MAX_PUBLIC_KEY_CHARS.
	MAX_USER_KEY_BYTES: 8 * 1024 * 1024,
	// Distinct user-id addresses recorded per key.
	MAX_KEY_EMAILS: 20,
	// D1 accepts at most 100 bound parameters per statement and the lookup binds
	// the user id plus every address, so stay clear of that ceiling.
	MAX_LOOKUP_EMAILS: 50,
	// Public key + private key + JSON overhead (escaped line breaks, the address
	// list).
	MAX_REQUEST_BYTES: 192 * 1024,
	MAX_LOOKUP_REQUEST_BYTES: 64 * 1024,
});
