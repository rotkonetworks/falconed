//! the signature format, frozen: both halves cover the context, the whole
//! hybrid verifying key and the message (v2 tags). a change here changes
//! what every verifier accepts: a breaking release, never a re-pin.

use falconed::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha512};

struct ConstRng(u8);
impl rand_core::TryRng for ConstRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(u32::from_le_bytes([self.0; 4]))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(u64::from_le_bytes([self.0; 8]))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        dst.fill(self.0);
        Ok(())
    }
}
impl rand_core::TryCryptoRng for ConstRng {}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// signatures for a fixed seed, rng and messages, plain and under a context
fn digest() -> String {
    let sk = SigningKey::from_seed(&[0x42; 32]);
    let vk = sk.verifying_key().unwrap();
    let mut h = Sha512::new();
    for (ctx, msg) in [
        (&b""[..], &b""[..]),
        (b"", b"zafu card"),
        (b"zid-card-v2", b"zafu card"),
    ] {
        let sig = sk.sign_with_context(&mut ConstRng(7), ctx, msg).unwrap();
        assert!(vk.verify_with_context(ctx, msg, &sig).is_ok());
        h.update(sig.to_bytes());
    }
    hex(&h.finalize())
}

const PINNED_SIGNATURE_DIGEST: &str =
    "1bdb700507609c625d7dbfd4b828b30e406900ca5c56cae835c54d24434cfc56b57743c70ea78b5267e3ce9204ce31ecfc957aa27986dd43e5cb33d3e9141436";

#[test]
fn signatures_are_pinned() {
    let d = digest();
    assert_eq!(d, PINNED_SIGNATURE_DIGEST);
}

#[test]
fn a_context_is_part_of_the_signature() {
    let sk = SigningKey::from_seed(&[0x42; 32]);
    let vk: VerifyingKey = sk.verifying_key().unwrap();
    let sig = sk.sign_with_context(&mut ConstRng(7), b"a", b"m").unwrap();
    assert!(vk.verify_with_context(b"a", b"m", &sig).is_ok());
    assert!(vk.verify_with_context(b"b", b"m", &sig).is_err());
    assert!(vk.verify(b"m", &sig).is_err());
    assert!(sk
        .sign_with_context(&mut ConstRng(7), &[0u8; 256], b"m")
        .is_err());
}
