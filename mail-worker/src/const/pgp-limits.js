// Bounds for the OpenPGP key store. They are enforced by the service before any
// row is written, so a client cannot park arbitrary data in D1 through the
// key routes.
export const PGP_LIMITS = Object.freeze({
	// A person rarely needs more than a handful of own keys (per identity, plus
	// a retired one kept to read old mail).
	MAX_OWN_KEYS: 10,
	MAX_CONTACT_KEYS: 1000,
	// Armored sizes. A public key that carries many third-party certifications
	// can be large; 256 KiB is far above a normal key and well below D1's row
	// limit. A private key has no foreign certifications, so it stays small.
	MAX_PUBLIC_KEY_CHARS: 256 * 1024,
	MAX_PRIVATE_KEY_CHARS: 64 * 1024,
	// Distinct user-id addresses recorded per key.
	MAX_KEY_EMAILS: 20,
	// D1 accepts at most 100 bound parameters per statement and the lookup binds
	// the user id plus every address, so stay clear of that ceiling.
	MAX_LOOKUP_EMAILS: 50,
	// Public key + private key + JSON overhead.
	MAX_REQUEST_BYTES: 512 * 1024,
	MAX_LOOKUP_REQUEST_BYTES: 64 * 1024,
});
