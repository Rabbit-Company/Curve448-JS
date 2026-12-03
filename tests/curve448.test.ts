import { describe, expect, test } from "bun:test";

import { Ed448, X448 } from "../src/curve448.ts";
import vectors from "./test-vectors.json";

const hex = (value: string) => Uint8Array.from(value.match(/../g) ?? [], (byte) => parseInt(byte, 16));
const toHex = (bytes: Uint8Array) => [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");

describe("Ed448", () => {
	test.each(vectors.ed448Rfc)("matches RFC 8032 test $name", async (vector) => {
		const secretKey = hex(vector.secret);
		const options = { context: hex(vector.context) };
		expect(toHex(await Ed448.publicKey(secretKey))).toBe(vector.public);
		expect(toHex(await Ed448.sign(hex(vector.message), secretKey, options))).toBe(vector.signature);
		expect(await Ed448.verify(hex(vector.signature), hex(vector.message), hex(vector.public), options)).toBe(true);
	});

	test.each(vectors.ed448)("matches Wycheproof test $tcId", async (vector) => {
		expect(await Ed448.verify(hex(vector.signature), hex(vector.message), hex(vector.publicKey))).toBe(vector.valid);
	});

	test("signs and verifies text, and a signature fits only its message, key and context", async () => {
		const signer = await Ed448.generateKeyPair();
		const other = await Ed448.generateKeyPair();
		expect(signer.secretKey).toHaveLength(Ed448.SECRET_KEY_LENGTH);
		expect(signer.publicKey).toHaveLength(Ed448.PUBLIC_KEY_LENGTH);

		const signature = await Ed448.sign("4d7f2a9c1e8b", signer.secretKey, { context: "passky" });
		expect(signature).toHaveLength(Ed448.SIGNATURE_LENGTH);
		expect(await Ed448.sign("4d7f2a9c1e8b", signer.secretKey, { context: "passky" })).toEqual(signature);

		expect(await Ed448.verify(signature, "4d7f2a9c1e8b", signer.publicKey, { context: "passky" })).toBe(true);
		expect(await Ed448.verify(signature, new TextEncoder().encode("4d7f2a9c1e8b"), signer.publicKey, { context: "passky" })).toBe(true);
		expect(await Ed448.verify(signature, "4d7f2a9c1e8b", signer.publicKey)).toBe(false);
		expect(await Ed448.verify(signature, "4d7f2a9c1e8c", signer.publicKey, { context: "passky" })).toBe(false);
		expect(await Ed448.verify(signature, "4d7f2a9c1e8b", other.publicKey, { context: "passky" })).toBe(false);
	});

	test("refuses wrong lengths and long contexts", async () => {
		const signer = await Ed448.generateKeyPair();
		const signature = await Ed448.sign("", signer.secretKey);

		await expect(Ed448.publicKey(new Uint8Array(56))).rejects.toThrow("secret key must be 57 bytes");
		await expect(Ed448.sign("", new Uint8Array(32))).rejects.toThrow("secret key must be 57 bytes");
		await expect(Ed448.sign("", signer.secretKey, { context: new Uint8Array(256) })).rejects.toThrow("context must be at most 255 bytes");
		expect(await Ed448.verify(signature.slice(1), "", signer.publicKey)).toBe(false);
		expect(await Ed448.verify(signature, "", signer.publicKey.slice(1))).toBe(false);
		expect(await Ed448.verify(signature, "", signer.publicKey, { context: new Uint8Array(256) })).toBe(false);
	});
});

describe("X448", () => {
	test("matches the RFC 7748 test vector", async () => {
		const alice = hex("9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b");
		const bob = hex("1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d");
		const shared = "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d";

		expect(toHex(await X448.publicKey(alice))).toBe(
			"9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0",
		);
		expect(toHex(await X448.sharedSecret(alice, await X448.publicKey(bob)))).toBe(shared);
		expect(toHex(await X448.sharedSecret(bob, await X448.publicKey(alice)))).toBe(shared);
	});

	test.each(vectors.x448)("matches Wycheproof test $tcId ($result)", async (vector) => {
		const result = X448.sharedSecret(hex(vector.secretKey), hex(vector.publicKey));
		if (vector.result === "valid") expect(toHex(await result)).toBe(vector.shared);
		else if (vector.result === "invalid") await expect(result).rejects.toThrow();
		else {
			const outcome = await result.then(toHex, (error: Error) => error.message);
			expect([vector.shared, "public key is invalid"]).toContain(outcome);
		}
	});

	test("both sides get the same secret, and only they do", async () => {
		const alice = await X448.generateKeyPair();
		const bob = await X448.generateKeyPair();
		const eve = await X448.generateKeyPair();
		expect(alice.secretKey).toHaveLength(X448.SECRET_KEY_LENGTH);
		expect(alice.publicKey).toHaveLength(X448.PUBLIC_KEY_LENGTH);

		const fromAlice = await X448.sharedSecret(alice.secretKey, bob.publicKey);
		expect(fromAlice).toHaveLength(X448.SHARED_SECRET_LENGTH);
		expect(await X448.sharedSecret(bob.secretKey, alice.publicKey)).toEqual(fromAlice);
		expect(await X448.sharedSecret(eve.secretKey, alice.publicKey)).not.toEqual(fromAlice);
	});

	test("refuses wrong lengths and weak public keys", async () => {
		const alice = await X448.generateKeyPair();
		const low = new Uint8Array(56);
		low[0] = 1;

		await expect(X448.publicKey(new Uint8Array(32))).rejects.toThrow("secret key must be 56 bytes");
		await expect(X448.sharedSecret(alice.secretKey, alice.publicKey.slice(1))).rejects.toThrow("public key must be 56 bytes");
		await expect(X448.sharedSecret(alice.secretKey, new Uint8Array(56))).rejects.toThrow("public key is invalid");
		await expect(X448.sharedSecret(alice.secretKey, low)).rejects.toThrow("public key is invalid");
	});
});

test("leaves the caller's secret keys unchanged", async () => {
	const signer = await Ed448.generateKeyPair();
	const agreement = await X448.generateKeyPair();
	const copies = [signer.secretKey.slice(), agreement.secretKey.slice()];

	await Ed448.sign("4d7f2a9c1e8b", signer.secretKey);
	await Ed448.publicKey(signer.secretKey);
	await X448.sharedSecret(agreement.secretKey, agreement.publicKey);
	await X448.publicKey(agreement.secretKey);

	expect([signer.secretKey, agreement.secretKey]).toEqual(copies);
});
