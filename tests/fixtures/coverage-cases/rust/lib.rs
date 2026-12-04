use ed25519_dalek::{Signature, Verifier, VerifyingKey};

pub fn check(key: &VerifyingKey, msg: &[u8], sig: &Signature) -> bool {
    key.verify(msg, sig).is_ok()
}
