/** A secret key and the public key that belongs to it. */
export interface KeyPair {
	/** The public key to share. */
	publicKey: Uint8Array;
	/** The secret key to keep private. */
	secretKey: Uint8Array;
}
/** Ed448 key generation, signing and strict verification (RFC 8032). */
export declare namespace Ed448 {
	/** Secret key length in bytes. */
	const SECRET_KEY_LENGTH = 57;
	/** Public key length in bytes. */
	const PUBLIC_KEY_LENGTH = 57;
	/** Signature length in bytes. */
	const SIGNATURE_LENGTH = 114;
	/** The longest context string RFC 8032 allows, in bytes. */
	const MAX_CONTEXT_LENGTH = 255;
	/** Options for signing and verifying. */
	interface Options {
		/**
		 * The RFC 8032 context string, at most 255 bytes. Text is encoded as UTF-8. A signature only verifies with the
		 * context it was made with, so a different context for each kind of message keeps signatures from being reused
		 * for another purpose. Empty by default, which is what OpenPGP and most other formats use.
		 */
		context?: string | Uint8Array;
	}
	/**
	 * Creates a random secret key with the platform's cryptographic random generator, and its public key.
	 *
	 * @returns {Promise<KeyPair>} The new key pair: a 57 byte public key and a 57 byte secret key.
	 *
	 * @example
	 * ```ts
	 * const { publicKey, secretKey } = await Ed448.generateKeyPair();
	 * ```
	 */
	function generateKeyPair(): Promise<KeyPair>;
	/**
	 * Computes the public key of a secret key.
	 *
	 * @param {Uint8Array} secretKey - A 57 byte secret key.
	 * @returns {Promise<Uint8Array>} The 57 byte public key. Rejects with `secret key must be 57 bytes` for other lengths.
	 *
	 * @example
	 * ```ts
	 * const { secretKey } = await Ed448.generateKeyPair();
	 * const publicKey = await Ed448.publicKey(secretKey);
	 * ```
	 */
	function publicKey(secretKey: Uint8Array): Promise<Uint8Array>;
	/**
	 * Signs a message. Ed448 signing is deterministic: the same message, key and context always give the same
	 * signature.
	 *
	 * @param {string | Uint8Array} message - The message. Text is encoded as UTF-8.
	 * @param {Uint8Array} secretKey - The 57 byte secret key.
	 * @param {Options} [options] - The context string.
	 * @returns {Promise<Uint8Array>} The 114 byte signature. Rejects with `secret key must be 57 bytes` or `context must be at most 255 bytes`.
	 *
	 * @example
	 * ```ts
	 * const { secretKey } = await Ed448.generateKeyPair();
	 * const signature = await Ed448.sign("4d7f2a9c1e8b", secretKey);
	 * ```
	 */
	function sign(message: string | Uint8Array, secretKey: Uint8Array, options?: Options): Promise<Uint8Array>;
	/**
	 * Checks a signature strictly. Non-canonical encodings, weak public keys, another context and wrong lengths are
	 * refused.
	 *
	 * @param {Uint8Array} signature - The 114 byte signature.
	 * @param {string | Uint8Array} message - The signed message. Text is encoded as UTF-8.
	 * @param {Uint8Array} publicKey - The 57 byte public key of the signer.
	 * @param {Options} [options] - The context string the signature was made with.
	 * @returns {Promise<boolean>} `true` only when the signature is valid.
	 *
	 * @example
	 * ```ts
	 * const { publicKey, secretKey } = await Ed448.generateKeyPair();
	 * const signature = await Ed448.sign("4d7f2a9c1e8b", secretKey, { context: "my-app invoice v1" });
	 * await Ed448.verify(signature, "4d7f2a9c1e8b", publicKey, { context: "my-app invoice v1" }); // true
	 * await Ed448.verify(signature, "4d7f2a9c1e8b", publicKey); // false: another context
	 * ```
	 */
	function verify(signature: Uint8Array, message: string | Uint8Array, publicKey: Uint8Array, options?: Options): Promise<boolean>;
}
/** X448 key generation and Diffie-Hellman key agreement (RFC 7748). */
export declare namespace X448 {
	/** Secret key length in bytes. */
	const SECRET_KEY_LENGTH = 56;
	/** Public key length in bytes. */
	const PUBLIC_KEY_LENGTH = 56;
	/** Shared secret length in bytes. */
	const SHARED_SECRET_LENGTH = 56;
	/**
	 * Creates a random secret key with the platform's cryptographic random generator, and its public key.
	 *
	 * @returns {Promise<KeyPair>} The new key pair: a 56 byte public key and a 56 byte secret key.
	 *
	 * @example
	 * ```ts
	 * const { publicKey, secretKey } = await X448.generateKeyPair();
	 * ```
	 */
	function generateKeyPair(): Promise<KeyPair>;
	/**
	 * Computes the public key of a secret key.
	 *
	 * @param {Uint8Array} secretKey - A 56 byte secret key.
	 * @returns {Promise<Uint8Array>} The 56 byte public key. Rejects with `secret key must be 56 bytes` for other lengths.
	 *
	 * @example
	 * ```ts
	 * const { secretKey } = await X448.generateKeyPair();
	 * const publicKey = await X448.publicKey(secretKey);
	 * ```
	 */
	function publicKey(secretKey: Uint8Array): Promise<Uint8Array>;
	/**
	 * Computes the secret shared with the owner of another public key. Both sides get the same value. It is not
	 * uniformly random, so derive keys from it with a key derivation function such as HKDF instead of using it as a key.
	 *
	 * @param {Uint8Array} secretKey - Your 56 byte secret key.
	 * @param {Uint8Array} publicKey - The other side's 56 byte public key.
	 * @returns {Promise<Uint8Array>} The 56 byte shared secret. Rejects with `secret key must be 56 bytes`,
	 * `public key must be 56 bytes`, or `public key is invalid` for a key of low order that would give a secret
	 * anyone can compute.
	 *
	 * @example
	 * ```ts
	 * const alice = await X448.generateKeyPair();
	 * const bob = await X448.generateKeyPair();
	 * const fromAlice = await X448.sharedSecret(alice.secretKey, bob.publicKey);
	 * const fromBob = await X448.sharedSecret(bob.secretKey, alice.publicKey); // equal to fromAlice
	 * ```
	 */
	function sharedSecret(secretKey: Uint8Array, publicKey: Uint8Array): Promise<Uint8Array>;
}

export {};
