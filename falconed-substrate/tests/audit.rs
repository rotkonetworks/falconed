use falconed_substrate::{Pair, Public, Signature};
use sp_core::crypto::Pair as _;

/// L2: substrate signs under its own context, so although the same seed gives
/// the same key, a signature made by either API does not verify in the other.
#[test]
fn fixed_substrate_and_plain_signatures_are_not_interchangeable() {
    let seed = [0x31u8; 32];
    let pair = Pair::from_seed_slice(&seed).unwrap();
    let plain = falconed::SigningKey::from_seed(&seed);
    assert_eq!(
        pair.public().verifying_key_bytes(),
        &plain.verifying_key().unwrap().to_bytes()
    );

    let msg = b"bytes that are both an extrinsic payload and a contact card";
    let plain_sig = plain.sign(msg).unwrap();
    assert!(!Pair::verify(
        &Signature(plain_sig.to_bytes()),
        msg,
        &pair.public()
    ));

    let sub_sig = pair.sign(msg);
    let vk = plain.verifying_key().unwrap();
    let sub = falconed::Signature::from_bytes(&sub_sig.0).unwrap();
    assert!(vk.verify(msg, &sub).is_err());
    // each still verifies in its own context
    assert!(Pair::verify(&sub_sig, msg, &pair.public()));
    assert!(vk
        .verify_with_context(falconed_substrate::SUBSTRATE_CONTEXT, msg, &sub)
        .is_ok());
}

/// Public/Signature decode never validates; verify fails closed on garbage.
#[test]
fn garbage_public_and_signature_fail_closed() {
    use codec::Decode;
    let p = Public::decode(&mut &[0u8; falconed_substrate::PUBLIC_IDENTITY_SIZE][..]).unwrap();
    let s = Signature::decode(&mut &[0u8; 730][..]).unwrap();
    assert!(!Pair::verify(&s, b"m", &p));
    let p = Public::decode(&mut &[0xffu8; falconed_substrate::PUBLIC_IDENTITY_SIZE][..]).unwrap();
    let s = Signature::decode(&mut &[0xffu8; 730][..]).unwrap();
    assert!(!Pair::verify(&s, b"m", &p));
    assert!(Public::decode(&mut &[0u8; 10][..]).is_err());
}

/// `Clone` copies the secret and `to_raw_vec` returns the master seed: both
/// required by `sp_core::Pair`, documented, not a defect.
#[test]
fn clone_copies_secret_and_to_raw_vec_returns_master_seed() {
    let seed = [0x32u8; 32];
    let pair = Pair::from_seed_slice(&seed).unwrap();
    let c = pair.clone();
    assert_eq!(c.to_raw_vec(), seed.to_vec());
}
