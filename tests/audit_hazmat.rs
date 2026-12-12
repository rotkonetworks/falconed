#![cfg(all(feature = "hazmat", feature = "zeroize", feature = "std"))]
use falconed::*;

/// L4: `Zeroize for SigningKey` clears both secrets: the falcon key and the
/// ed25519 seed, which no longer leaks through `to_bytes()`.
#[test]
fn fixed_zeroize_clears_both_secrets() {
    use zeroize::Zeroize;
    let mut sk = SigningKey::from_seed(&[0x5a; 32]);
    let ed_before = sk.ed25519_key().to_bytes();
    assert_ne!(ed_before, [0u8; 32]);
    sk.zeroize();
    assert!(sk.falcon_secret_key_bytes().iter().all(|b| *b == 0));
    assert_eq!(sk.ed25519_key().to_bytes(), [0u8; 32]);
    assert_ne!(sk.to_bytes()[..32], ed_before);
    assert!(sk.sign(b"x").is_err());
}

/// with `serde` + `hazmat`, the inner ed25519 secret key is serde-serializable
/// (falconed's serde feature turns on ed25519-dalek/serde).
#[cfg(feature = "serde")]
#[test]
fn serde_feature_makes_inner_ed25519_secret_serializable() {
    fn is_ser<T: serde::Serialize>(_: &T) {}
    let sk = SigningKey::from_seed(&[0x5b; 32]);
    is_ser(sk.ed25519_key());
}
