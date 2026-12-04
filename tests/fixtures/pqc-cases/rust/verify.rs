use ed25519_dalek::{Signature, Verifier, VerifyingKey};

pub const RELEASE_SIGNATURE_HEADER: &str = "x-example-release-signature-ed25519";

pub fn check(headers: &std::collections::HashMap<String, String>, key: &VerifyingKey, body: &[u8], sig: [u8; 64]) -> bool {
    if headers.get(RELEASE_SIGNATURE_HEADER).is_none() {
        return false;
    }
    verify_body(key, body, sig)
}

fn verify_body(key: &VerifyingKey, body: &[u8], sig: [u8; 64]) -> bool {
    key.verify(body, &Signature::from_bytes(&sig)).is_ok()
}
