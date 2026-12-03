use ed448_goldilocks::{CompressedEdwardsY, Signature, SigningKey, VerifyingKey};
use wasm_bindgen::prelude::*;
use x448::X448_BASEPOINT_BYTES;
use zeroize::{Zeroize, Zeroizing};

pub const ED448_SECRET_KEY_LENGTH: usize = 57;
pub const ED448_PUBLIC_KEY_LENGTH: usize = 57;
pub const ED448_SIGNATURE_LENGTH: usize = 114;
pub const MAX_CONTEXT_LENGTH: usize = 255;

type PointBytes = [u8; ED448_PUBLIC_KEY_LENGTH];
pub const X448_SECRET_KEY_LENGTH: usize = 56;
pub const X448_PUBLIC_KEY_LENGTH: usize = 56;
pub const X448_SHARED_SECRET_LENGTH: usize = 56;

fn signing_key(secret: &[u8]) -> Result<SigningKey, String> {
    SigningKey::try_from(secret)
        .map_err(|_| format!("secret key must be {ED448_SECRET_KEY_LENGTH} bytes"))
}

/// A point encoding is accepted only in its one canonical form: y below the field prime, the unused bits clear and
/// no sign bit when x is 0. The crate only checks that the point is on the curve, so without this a public key or
/// the R of a signature could be written in more than one way.
fn canonical(bytes: &PointBytes) -> bool {
    CompressedEdwardsY(*bytes)
        .decompress_unchecked()
        .into_option()
        .is_some_and(|point| point.compress().0 == *bytes)
}

pub fn ed448_public_key(secret: &[u8]) -> Result<Vec<u8>, String> {
    Ok(signing_key(secret)?.verifying_key().to_bytes().to_vec())
}

pub fn ed448_sign(secret: &[u8], message: &[u8], context: &[u8]) -> Result<Vec<u8>, String> {
    if context.len() > MAX_CONTEXT_LENGTH {
        return Err(format!(
            "context must be at most {MAX_CONTEXT_LENGTH} bytes"
        ));
    }
    let signature = signing_key(secret)?
        .sign_ctx(context, message)
        .map_err(|_| "signing failed".to_string())?;
    Ok(signature.to_bytes().to_vec())
}

pub fn ed448_verify(public: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    if context.len() > MAX_CONTEXT_LENGTH {
        return false;
    }
    let Ok(public) = PointBytes::try_from(public) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(signature) else {
        return false;
    };
    let Ok(r) = PointBytes::try_from(signature.r_bytes().as_slice()) else {
        return false;
    };
    if !canonical(&public) || !canonical(&r) {
        return false;
    }
    let Ok(key) = VerifyingKey::from_bytes(&public) else {
        return false;
    };

    key.verify_ctx(&signature, context, message).is_ok()
}

fn x448_secret(secret: &[u8]) -> Result<Zeroizing<[u8; X448_SECRET_KEY_LENGTH]>, String> {
    <[u8; X448_SECRET_KEY_LENGTH]>::try_from(secret)
        .map(Zeroizing::new)
        .map_err(|_| format!("secret key must be {X448_SECRET_KEY_LENGTH} bytes"))
}

pub fn x448_public_key(secret: &[u8]) -> Result<Vec<u8>, String> {
    let secret = x448_secret(secret)?;
    let public = x448::x448(*secret, X448_BASEPOINT_BYTES).ok_or("key agreement failed")?;
    Ok(public.to_vec())
}

/// RFC 7748 X448. Public keys of low order, and any other key that gives the all-zero secret, are refused, so the
/// result always depends on both secret keys.
pub fn x448_shared_secret(secret: &[u8], public: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let secret = x448_secret(secret)?;
    let public = <[u8; X448_PUBLIC_KEY_LENGTH]>::try_from(public)
        .map_err(|_| format!("public key must be {X448_PUBLIC_KEY_LENGTH} bytes"))?;
    let shared = Zeroizing::new(x448::x448(*secret, public).ok_or("public key is invalid")?);
    if shared.iter().all(|&byte| byte == 0) {
        return Err("public key is invalid".to_string());
    }
    Ok(Zeroizing::new(shared.to_vec()))
}

fn wiped<T>(result: Result<T, String>, secret: &mut Vec<u8>) -> Result<T, JsValue> {
    secret.zeroize();
    result.map_err(|error| JsValue::from_str(&error))
}

#[wasm_bindgen(js_name = ed448_public_key)]
pub fn js_ed448_public_key(mut secret: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    let result = ed448_public_key(&secret);
    wiped(result, &mut secret)
}

#[wasm_bindgen(js_name = ed448_sign)]
pub fn js_ed448_sign(
    mut secret: Vec<u8>,
    message: Vec<u8>,
    context: Vec<u8>,
) -> Result<Vec<u8>, JsValue> {
    let result = ed448_sign(&secret, &message, &context);
    wiped(result, &mut secret)
}

#[wasm_bindgen(js_name = ed448_verify)]
pub fn js_ed448_verify(
    public: Vec<u8>,
    message: Vec<u8>,
    context: Vec<u8>,
    signature: Vec<u8>,
) -> bool {
    ed448_verify(&public, &message, &context, &signature)
}

#[wasm_bindgen(js_name = x448_public_key)]
pub fn js_x448_public_key(mut secret: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    let result = x448_public_key(&secret);
    wiped(result, &mut secret)
}

#[wasm_bindgen(js_name = x448_shared_secret)]
pub fn js_x448_shared_secret(mut secret: Vec<u8>, public: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    let result = x448_shared_secret(&secret, &public).map(|shared| shared.to_vec());
    wiped(result, &mut secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct RfcVector {
        name: String,
        secret: String,
        public: String,
        context: String,
        message: String,
        signature: String,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Ed448Vector {
        tc_id: u32,
        comment: String,
        public_key: String,
        message: String,
        signature: String,
        valid: bool,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct X448Vector {
        tc_id: u32,
        comment: String,
        secret_key: String,
        public_key: String,
        shared: String,
        result: String,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Vectors {
        ed448_rfc: Vec<RfcVector>,
        ed448: Vec<Ed448Vector>,
        x448: Vec<X448Vector>,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!("../tests/test-vectors.json")).unwrap()
    }

    fn h(value: &str) -> Vec<u8> {
        hex::decode(value).unwrap()
    }

    #[test]
    fn matches_the_rfc_8032_test_vectors() {
        for vector in vectors().ed448_rfc {
            let (secret, public, context, message) = (
                h(&vector.secret),
                h(&vector.public),
                h(&vector.context),
                h(&vector.message),
            );
            assert_eq!(
                ed448_public_key(&secret).unwrap(),
                public,
                "{}",
                vector.name
            );
            assert_eq!(
                ed448_sign(&secret, &message, &context).unwrap(),
                h(&vector.signature),
                "{}",
                vector.name
            );
            assert!(
                ed448_verify(&public, &message, &context, &h(&vector.signature)),
                "{}",
                vector.name
            );
        }
    }

    #[test]
    fn matches_the_wycheproof_ed448_test_vectors() {
        for vector in vectors().ed448 {
            let result = ed448_verify(
                &h(&vector.public_key),
                &h(&vector.message),
                b"",
                &h(&vector.signature),
            );
            assert_eq!(
                result, vector.valid,
                "test {} ({})",
                vector.tc_id, vector.comment
            );
        }
    }

    #[test]
    fn signatures_are_bound_to_the_context_message_and_key() {
        let secret = [7u8; ED448_SECRET_KEY_LENGTH];
        let public = ed448_public_key(&secret).unwrap();
        let signature = ed448_sign(&secret, b"4d7f2a9c1e8b", b"passky").unwrap();

        assert!(ed448_verify(
            &public,
            b"4d7f2a9c1e8b",
            b"passky",
            &signature
        ));
        assert!(!ed448_verify(&public, b"4d7f2a9c1e8b", b"", &signature));
        assert!(!ed448_verify(
            &public,
            b"4d7f2a9c1e8c",
            b"passky",
            &signature
        ));
        assert!(!ed448_verify(
            &ed448_public_key(&[8; 57]).unwrap(),
            b"4d7f2a9c1e8b",
            b"passky",
            &signature
        ));
        for index in 0..signature.len() {
            let mut changed = signature.clone();
            changed[index] ^= 1;
            assert!(
                !ed448_verify(&public, b"4d7f2a9c1e8b", b"passky", &changed),
                "byte {index}"
            );
        }
    }

    #[test]
    fn refuses_non_canonical_point_encodings() {
        let secret = [7u8; ED448_SECRET_KEY_LENGTH];
        let public = ed448_public_key(&secret).unwrap();
        let signature = ed448_sign(&secret, b"", b"").unwrap();
        assert!(canonical(&public.clone().try_into().unwrap()));

        for bit in 0..7 {
            let mut changed = public.clone();
            changed[56] |= 1 << bit;
            assert!(
                !ed448_verify(&changed, b"", b"", &signature),
                "unused bit {bit}"
            );
        }

        // The identity point (y = 1) written with the sign bit of x set, and written as y = p + 1.
        let mut identity = [0u8; 57];
        identity[0] = 1;
        assert!(canonical(&identity));
        let mut signed_identity = identity;
        signed_identity[56] = 0x80;
        assert!(!canonical(&signed_identity));
        let mut above_prime = [0xffu8; 57];
        above_prime[..28].fill(0);
        above_prime[56] = 0;
        assert!(!canonical(&above_prime));
    }

    #[test]
    fn rejects_wrong_lengths_and_long_contexts() {
        let secret = [7u8; ED448_SECRET_KEY_LENGTH];
        let public = ed448_public_key(&secret).unwrap();
        let signature = ed448_sign(&secret, b"", &[1; 255]).unwrap();

        assert_eq!(
            ed448_public_key(&[0; 56]),
            Err("secret key must be 57 bytes".to_string())
        );
        assert_eq!(
            ed448_sign(&[0; 58], b"", b""),
            Err("secret key must be 57 bytes".to_string())
        );
        assert_eq!(
            ed448_sign(&secret, b"", &[1; 256]),
            Err("context must be at most 255 bytes".to_string())
        );
        assert!(ed448_verify(&public, b"", &[1; 255], &signature));
        assert!(!ed448_verify(&public, b"", &[1; 256], &signature));
        assert!(!ed448_verify(&public[..56], b"", &[1; 255], &signature));
        assert!(!ed448_verify(&public, b"", &[1; 255], &signature[..113]));
    }

    #[test]
    fn matches_the_rfc_7748_test_vectors() {
        let alice = h(
            "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
        );
        let bob = h(
            "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d",
        );
        let alice_public = x448_public_key(&alice).unwrap();
        let bob_public = x448_public_key(&bob).unwrap();
        let shared = h(
            "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d",
        );

        assert_eq!(
            alice_public,
            h(
                "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0"
            )
        );
        assert_eq!(
            bob_public,
            h(
                "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609"
            )
        );
        assert_eq!(*x448_shared_secret(&alice, &bob_public).unwrap(), shared);
        assert_eq!(*x448_shared_secret(&bob, &alice_public).unwrap(), shared);

        let (mut k, mut u) = (X448_BASEPOINT_BYTES.to_vec(), X448_BASEPOINT_BYTES.to_vec());
        for iteration in 1..=1000 {
            let next = x448_shared_secret(&k, &u).unwrap().to_vec();
            u = std::mem::replace(&mut k, next);
            if iteration == 1 {
                assert_eq!(
                    k,
                    h(
                        "3f482c8a9f19b01e6c46ee9711d9dc14fd4bf67af30765c2ae2b846a4d23a8cd0db897086239492caf350b51f833868b9bc2b3bca9cf4113"
                    )
                );
            }
        }
        assert_eq!(
            k,
            h(
                "aa3b4749d55b9daf1e5b00288826c467274ce3ebbdd5c17b975e09d4af6c67cf10d087202db88286e2b79fceea3ec353ef54faa26e219f38"
            )
        );
    }

    #[test]
    fn matches_the_wycheproof_x448_test_vectors() {
        for vector in vectors().x448 {
            let result = x448_shared_secret(&h(&vector.secret_key), &h(&vector.public_key));
            let name = format!("test {} ({})", vector.tc_id, vector.comment);
            match vector.result.as_str() {
                "valid" => assert_eq!(*result.expect(&name), h(&vector.shared), "{name}"),
                "invalid" => assert!(result.is_err(), "{name}"),
                _ => match result {
                    Ok(shared) => assert_eq!(*shared, h(&vector.shared), "{name}"),
                    Err(error) => assert_eq!(error, "public key is invalid", "{name}"),
                },
            }
        }
    }

    #[test]
    fn x448_rejects_wrong_lengths_and_weak_keys() {
        assert_eq!(
            x448_public_key(&[0; 55]),
            Err("secret key must be 56 bytes".to_string())
        );
        assert_eq!(
            x448_shared_secret(&[0; 57], &[5; 56]).unwrap_err(),
            "secret key must be 56 bytes"
        );
        assert_eq!(
            x448_shared_secret(&[0; 56], &[5; 55]).unwrap_err(),
            "public key must be 56 bytes"
        );
        assert_eq!(
            x448_shared_secret(&[0; 56], &[0; 56]).unwrap_err(),
            "public key is invalid"
        );
    }
}
