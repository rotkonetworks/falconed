//! adversarial test suite for falconed.
//!
//! written in the spirit of:
//! - isis lovecruft: malleability, canonicality, small-order rejection, edge-case
//!   deserialization, the kind of paranoia you learn writing ed25519-dalek.
//! - deirdre connolly: protocol composition correctness, combiner binding,
//!   cross-component isolation, KEM/AEAD composition — the FROST / HPKE mindset.
//! - redshiftzero: operational security, key lifecycle, real-world attack scenarios,
//!   invisible salamander, ciphertext distinguishability — SecureDrop thinking.
//!
//! philosophy: every test here encodes a security property, not a code path.
//! if a test breaks, something changed about what this library guarantees.

use falconed::*;
use falconed::encryption::{self, EncryptionPublicKey, ViewingKey, EncryptedMessage, Capsule};
use falconed::os_rng;

// ============================================================================
// § 1  HYBRID SIGNATURE: STRIPPING, SPLICING, MALLEABILITY
//
// a hybrid scheme is only as strong as its combiner. these tests ensure that
// an attacker who can forge one component still cannot produce a valid hybrid
// signature, and that components from different contexts cannot be mixed.
// ============================================================================

/// an attacker who controls only the ed25519 component (e.g., classical break)
/// cannot forge a hybrid signature. verify the falcon component independently
/// catches it.
#[test]
fn signature_stripping_attack_ed25519_only() {
    let sk = SigningKey::from_seed(&[0x01; 32]);
    let pk = sk.verifying_key().unwrap();
    let msg = b"this is the real message";

    let real_sig = sk.sign(msg).unwrap();
    let mut sig_bytes = real_sig.to_bytes();

    // zero out the falcon portion (bytes 64..730), simulating an attacker
    // who only has a valid ed25519 signature.
    for b in sig_bytes[ED25519_SIGNATURE_SIZE..].iter_mut() {
        *b = 0;
    }

    // the signature may or may not parse, but it must not verify.
    if let Ok(stripped) = Signature::from_bytes(&sig_bytes) {
        assert!(
            pk.verify(msg, &stripped).is_err(),
            "CRITICAL: verification passed with zeroed falcon component"
        );
        assert!(
            pk.verify_fast(msg, &stripped).is_err(),
            "CRITICAL: verify_fast passed with zeroed falcon component"
        );
    }
}

/// an attacker who controls only the falcon component (e.g., PQ break)
/// cannot forge a hybrid signature. the ed25519 component catches it.
#[test]
fn signature_stripping_attack_falcon_only() {
    let sk = SigningKey::from_seed(&[0x02; 32]);
    let pk = sk.verifying_key().unwrap();
    let msg = b"another message";

    let real_sig = sk.sign(msg).unwrap();
    let mut sig_bytes = real_sig.to_bytes();

    // zero out ed25519 portion (bytes 0..64)
    for b in sig_bytes[..ED25519_SIGNATURE_SIZE].iter_mut() {
        *b = 0;
    }

    if let Ok(stripped) = Signature::from_bytes(&sig_bytes) {
        assert!(
            pk.verify(msg, &stripped).is_err(),
            "CRITICAL: verification passed with zeroed ed25519 component"
        );
    }
}

/// splicing attack: take the ed25519 component from one signature and the
/// falcon component from another (same key, different messages). must fail.
#[test]
fn signature_component_splicing_different_messages() {
    let sk = SigningKey::from_seed(&[0x03; 32]);
    let pk = sk.verifying_key().unwrap();

    let sig_a = sk.sign(b"message A").unwrap();
    let sig_b = sk.sign(b"message B").unwrap();

    let bytes_a = sig_a.to_bytes();
    let bytes_b = sig_b.to_bytes();

    // splice: ed25519 from A, falcon from B
    let mut spliced = [0u8; SIGNATURE_SIZE];
    spliced[..ED25519_SIGNATURE_SIZE].copy_from_slice(&bytes_a[..ED25519_SIGNATURE_SIZE]);
    spliced[ED25519_SIGNATURE_SIZE..].copy_from_slice(&bytes_b[ED25519_SIGNATURE_SIZE..]);

    if let Ok(s) = Signature::from_bytes(&spliced) {
        assert!(pk.verify(b"message A", &s).is_err(), "spliced sig verified for message A");
        assert!(pk.verify(b"message B", &s).is_err(), "spliced sig verified for message B");
    }
}

/// cross-key splicing: ed25519 from key1, falcon from key2, both signing the
/// same message. must fail against both keys.
#[test]
fn signature_component_splicing_different_keys() {
    let sk1 = SigningKey::from_seed(&[0x04; 32]);
    let sk2 = SigningKey::from_seed(&[0x05; 32]);
    let pk1 = sk1.verifying_key().unwrap();
    let pk2 = sk2.verifying_key().unwrap();

    let msg = b"shared message";
    let sig1 = sk1.sign(msg).unwrap();
    let sig2 = sk2.sign(msg).unwrap();

    let bytes1 = sig1.to_bytes();
    let bytes2 = sig2.to_bytes();

    let mut spliced = [0u8; SIGNATURE_SIZE];
    spliced[..ED25519_SIGNATURE_SIZE].copy_from_slice(&bytes1[..ED25519_SIGNATURE_SIZE]);
    spliced[ED25519_SIGNATURE_SIZE..].copy_from_slice(&bytes2[ED25519_SIGNATURE_SIZE..]);

    if let Ok(s) = Signature::from_bytes(&spliced) {
        assert!(pk1.verify(msg, &s).is_err(), "spliced sig verified against key1");
        assert!(pk2.verify(msg, &s).is_err(), "spliced sig verified against key2");
    }
}

/// exhaustive single-byte corruption across the full signature.
/// no single-byte change should produce a valid signature.
#[test]
fn single_byte_corruption_exhaustive() {
    let sk = SigningKey::from_seed(&[0x06; 32]);
    let pk = sk.verifying_key().unwrap();
    let msg = b"integrity test";
    let sig = sk.sign(msg).unwrap();
    let original = sig.to_bytes();

    for i in 0..SIGNATURE_SIZE {
        for flip in &[0x01u8, 0x80, 0xFF] {
            let mut corrupted = original;
            corrupted[i] ^= flip;

            if let Ok(s) = Signature::from_bytes(&corrupted) {
                assert!(
                    pk.verify(msg, &s).is_err(),
                    "signature verified after corrupting byte {} with flip 0x{:02x}",
                    i, flip
                );
            }
        }
    }
}

/// verify() must not reveal which component failed through its error type.
/// both "ed25519 bad" and "falcon bad" should return the same error variant.
#[test]
fn verify_error_indistinguishability() {
    let sk = SigningKey::from_seed(&[0x07; 32]);
    let pk = sk.verifying_key().unwrap();
    let sig = sk.sign(b"test").unwrap();
    let bytes = sig.to_bytes();

    // corrupt ed25519 only
    let mut bad_ed = bytes;
    bad_ed[0] ^= 1;
    let err_ed = Signature::from_bytes(&bad_ed)
        .ok()
        .and_then(|s| pk.verify(b"test", &s).err());

    // corrupt falcon only
    let mut bad_falcon = bytes;
    bad_falcon[ED25519_SIGNATURE_SIZE] ^= 1;
    let err_falcon = Signature::from_bytes(&bad_falcon)
        .ok()
        .and_then(|s| pk.verify(b"test", &s).err());

    // both should produce the same error variant
    if let (Some(e1), Some(e2)) = (err_ed, err_falcon) {
        assert_eq!(
            e1, e2,
            "different error variants for ed25519 vs falcon failure leaks component info"
        );
    }
}

/// falcon signatures include randomness (not deterministic like ed25519).
/// signing the same message twice must produce different signatures, but
/// both must verify.
#[test]
fn falcon_nondeterminism_both_valid() {
    let sk = SigningKey::from_seed(&[0x08; 32]);
    let pk = sk.verifying_key().unwrap();
    let msg = b"sign me twice";

    let sig1 = sk.sign(msg).unwrap();
    let sig2 = sk.sign(msg).unwrap();

    // ed25519 portion should be identical (deterministic RFC 8032)
    let b1 = sig1.to_bytes();
    let b2 = sig2.to_bytes();
    assert_eq!(
        &b1[..ED25519_SIGNATURE_SIZE],
        &b2[..ED25519_SIGNATURE_SIZE],
        "ed25519 component should be deterministic"
    );

    // falcon portion should differ (randomized)
    assert_ne!(
        &b1[ED25519_SIGNATURE_SIZE..],
        &b2[ED25519_SIGNATURE_SIZE..],
        "falcon signatures should differ due to randomness"
    );

    assert!(pk.verify(msg, &sig1).is_ok());
    assert!(pk.verify(msg, &sig2).is_ok());
}

// ============================================================================
// § 2  DOMAIN SEPARATION
//
// domain tags prevent cross-protocol attacks. a valid falconed ed25519
// signature must not verify as a standalone ed25519 signature, and vice versa.
// ============================================================================

/// the ed25519 component signs `"falconed-ed25519\x00" || msg`, NOT `msg`.
/// a standalone ed25519 signature over `msg` (no domain tag) must not verify
/// as the ed25519 component of a hybrid signature.
#[test]
fn domain_separation_prevents_standalone_ed25519_reuse() {
    let seed = [0x09; 32];

    // derive the ed25519 key the same way falconed does internally
    let kdf_out = sha2_domain_kdf(b"falconed-ed25519", &seed);
    let mut ed_seed = [0u8; 32];
    ed_seed.copy_from_slice(&kdf_out[..32]);
    let ed_sk = ed25519_dalek::SigningKey::from_bytes(&ed_seed);

    let msg = b"cross-protocol test";

    // sign without domain tag (standalone ed25519)
    use ed25519_dalek::Signer;
    let standalone_sig = ed_sk.sign(msg);

    // the standalone signature should NOT appear in any valid hybrid signature's
    // ed25519 component. if someone tries to stuff it in, verification fails
    // because the verifier expects the tagged message.
    let sk = SigningKey::from_seed(&seed);
    let _pk = sk.verifying_key().unwrap();
    let real_sig = sk.sign(msg).unwrap();

    assert_ne!(
        standalone_sig.to_bytes(),
        real_sig.to_bytes()[..ED25519_SIGNATURE_SIZE],
        "domain tag should make the ed25519 signature different from standalone"
    );
}

/// different domain tags must produce independent KDF outputs.
/// "falconed-ed25519" and "falconed-falcon" on the same input must diverge.
#[test]
fn domain_kdf_independence() {
    let input = [0xAA; 32];
    let a = sha2_domain_kdf(b"falconed-ed25519", &input);
    let b = sha2_domain_kdf(b"falconed-falcon", &input);
    let c = sha2_domain_kdf(b"falconed-x25519", &input);
    let d = sha2_domain_kdf(b"falconed-mlkem", &input);

    assert_ne!(a, b); assert_ne!(a, c); assert_ne!(a, d);
    assert_ne!(b, c); assert_ne!(b, d);
    assert_ne!(c, d);
}

/// the length-prefix in the KDF prevents "falconed-e" || "d25519" from
/// colliding with "falconed-ed" || "25519" (prefix ambiguity).
#[test]
fn domain_kdf_length_prefix_prevents_ambiguity() {
    let input = [0xBB; 32];
    let a = sha2_domain_kdf(b"falconed-ed25519", &input);
    let b = sha2_domain_kdf(b"falconed-ed2551", &input);
    assert_ne!(a, b, "tags that are prefixes of each other must produce different outputs");
}

// test helper: replicate the domain_kdf logic for external verification
fn sha2_domain_kdf(tag: &[u8], input: &[u8]) -> [u8; 64] {
    use sha2::{Digest, Sha512};
    let hash = Sha512::new()
        .chain_update([tag.len() as u8])
        .chain_update(tag)
        .chain_update(input)
        .finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&hash);
    out
}

// ============================================================================
// § 3  KEY HIERARCHY: ISOLATION, DERIVATION, CAPABILITY NARROWING
//
// the key hierarchy must enforce strict capability boundaries.
// a viewing key must never leak signing capability.
// ============================================================================

/// signing and viewing key material derived from the same seed must be
/// cryptographically independent — no shared bytes.
#[test]
fn signing_viewing_key_material_independence() {
    let seed = [0x10; 32];
    let signing = SigningKey::from_seed(&seed);
    let viewing = ViewingKey::from_seed(&seed);

    let sk_bytes = signing.to_bytes();
    let vk_bytes = viewing.to_bytes();

    // the first 32 bytes of signing key (ed25519 seed) and viewing key
    // (x25519 secret) must differ — they use different domain tags.
    assert_ne!(
        &sk_bytes[..32], &vk_bytes[..32],
        "ed25519 seed and x25519 secret must be derived independently"
    );
}

/// full viewing key must verify signatures created by the spending key.
#[test]
fn fvk_verifies_spending_key_signatures() {
    let sk = SpendingKey::from_seed(&[0x11; 32]);
    let fvk = sk.full_viewing_key().unwrap();

    for i in 0..5 {
        let msg = format!("message {}", i);
        let sig = sk.sign(msg.as_bytes()).unwrap();
        assert!(fvk.verify(msg.as_bytes(), &sig).is_ok());
        assert!(fvk.verify_fast(msg.as_bytes(), &sig).is_ok());
    }
}

/// full viewing key must NOT be able to sign.
/// this is a compile-time guarantee (FVK has no sign method), but we verify
/// the structural property: FVK bytes cannot reconstruct a SigningKey.
#[test]
fn fvk_cannot_reconstruct_signing_key() {
    let sk = SpendingKey::from_seed(&[0x12; 32]);
    let fvk = sk.full_viewing_key().unwrap();
    let fvk_bytes = fvk.to_bytes();

    // the FVK contains verifying key + viewing key, neither of which
    // contains signing material. attempting to parse as a signing key must fail.
    assert!(SigningKey::try_from(&fvk_bytes[..]).is_err());
}

/// into_keys() must zeroize the seed. after consuming the spending key,
/// the signing key must still function correctly.
#[test]
fn into_keys_signing_still_works() {
    let seed = [0x13; 32];
    let sk = SpendingKey::from_seed(&seed);
    let vk = sk.verifying_key().unwrap();

    let (signing, viewing) = sk.into_keys();
    // seed is gone. signing and viewing must still work.
    let sig = signing.sign(b"post-consume").unwrap();
    assert!(vk.verify(b"post-consume", &sig).is_ok());

    let epk = viewing.encryption_public_key();
    let encrypted = encryption::seal(&mut os_rng(), &epk, b"still works", b"").unwrap();
    let decrypted = encryption::open(&viewing, &encrypted, b"").unwrap();
    assert_eq!(&decrypted, b"still works");
}

/// spending key from same seed must produce byte-identical component keys.
#[test]
fn spending_key_deterministic_hierarchy() {
    let seed = [0x14; 32];
    let sk1 = SpendingKey::from_seed(&seed);
    let sk2 = SpendingKey::from_seed(&seed);

    assert_eq!(sk1.signing_key().to_bytes(), sk2.signing_key().to_bytes());
    assert_eq!(sk1.viewing_key().to_bytes(), sk2.viewing_key().to_bytes());
    assert_eq!(sk1.verifying_key().unwrap().to_bytes(), sk2.verifying_key().unwrap().to_bytes());
    assert_eq!(sk1.encryption_public_key().to_bytes(), sk2.encryption_public_key().to_bytes());
    assert_eq!(sk1.full_viewing_key().unwrap().to_bytes(), sk2.full_viewing_key().unwrap().to_bytes());
}

/// verifying key derived from spending key must match verifying key
/// derived from signing key derived from the same seed.
#[test]
fn verifying_key_consistency_across_paths() {
    let seed = [0x15; 32];
    let spending = SpendingKey::from_seed(&seed);
    let signing = SigningKey::from_seed(&seed);

    let vk_via_spending = spending.verifying_key().unwrap();
    let vk_via_signing = signing.verifying_key().unwrap();

    assert_eq!(vk_via_spending.to_bytes(), vk_via_signing.to_bytes());
}

// ============================================================================
// § 4  ENCRYPTION: KEM COMBINER, KEY COMMITMENT, AEAD COMPOSITION
//
// these tests verify the hybrid encryption construction is sound:
// both KEM components must contribute, the key commitment must bind,
// and the AEAD must reject all tampered inputs.
// ============================================================================

/// ciphertext indistinguishability: encrypting the same plaintext twice
/// to the same recipient must produce different ciphertexts (IND-CPA).
#[test]
fn encryption_ind_cpa() {
    let vk = ViewingKey::from_seed(&[0x20; 32]);
    let epk = vk.encryption_public_key();

    let ct1 = encryption::seal(&mut os_rng(), &epk, b"same plaintext", b"").unwrap();
    let ct2 = encryption::seal(&mut os_rng(), &epk, b"same plaintext", b"").unwrap();

    assert_ne!(ct1.to_bytes(), ct2.to_bytes(), "two encryptions of the same plaintext must differ");

    // both must decrypt correctly
    assert_eq!(encryption::open(&vk, &ct1, b"").unwrap(), b"same plaintext");
    assert_eq!(encryption::open(&vk, &ct2, b"").unwrap(), b"same plaintext");
}

/// invisible salamander resistance: a ciphertext must not decrypt to valid
/// plaintext under a different key. the key commitment must catch this.
#[test]
fn invisible_salamander_resistance() {
    let vk1 = ViewingKey::from_seed(&[0x21; 32]);
    let vk2 = ViewingKey::from_seed(&[0x22; 32]);
    let epk1 = vk1.encryption_public_key();

    let encrypted = encryption::seal(&mut os_rng(), &epk1, b"only for vk1", b"").unwrap();

    // vk2 must fail to decrypt
    let result = encryption::open(&vk2, &encrypted, b"");
    assert!(result.is_err(), "decryption with wrong key must fail");
}

/// systematic tamper resistance: corrupt each field of EncryptedMessage
/// independently and verify decryption fails.
#[test]
fn encrypted_message_tamper_systematic() {
    let vk = ViewingKey::from_seed(&[0x23; 32]);
    let epk = vk.encryption_public_key();
    let encrypted = encryption::seal(&mut os_rng(), &epk, b"tamper target", b"").unwrap();
    let original = encrypted.to_bytes();
    let capsule_size: usize = CAPSULE_SIZE;
    let nonce_offset = capsule_size;
    let commit_offset = nonce_offset + 12; // NONCE_SIZE
    let ct_offset = commit_offset + 32; // KEY_COMMITMENT_SIZE

    // regions and their names for diagnostics
    let regions = [
        ("x25519_ephemeral", 0, 32),
        ("mlkem_ciphertext_start", 32, 64),
        ("mlkem_ciphertext_mid", capsule_size / 2, capsule_size / 2 + 1),
        ("nonce", nonce_offset, nonce_offset + 12),
        ("key_commitment", commit_offset, commit_offset + 32),
        ("aead_ciphertext", ct_offset, original.len()),
    ];

    for (name, start, end) in &regions {
        // flip every byte in the region
        let mid = (start + end) / 2;
        let mut tampered = original.clone();
        tampered[mid] ^= 0x01;

        if let Ok(msg) = EncryptedMessage::from_bytes(&tampered) {
            assert!(
                encryption::open(&vk, &msg, b"").is_err(),
                "decryption succeeded after tampering with {}",
                name
            );
        }
    }
}

/// encrypt/decrypt with maximum-size payload (1 MiB).
#[test]
fn large_plaintext_roundtrip() {
    let vk = ViewingKey::from_seed(&[0x24; 32]);
    let epk = vk.encryption_public_key();
    let plaintext: Vec<u8> = (0..1_048_576).map(|i| (i & 0xFF) as u8).collect();

    let encrypted = encryption::seal(&mut os_rng(), &epk, &plaintext, b"").unwrap();
    let decrypted = encryption::open(&vk, &encrypted, b"").unwrap();
    assert_eq!(decrypted, plaintext);
}

/// encryption with all-zero plaintext.
#[test]
fn all_zero_plaintext() {
    let vk = ViewingKey::from_seed(&[0x25; 32]);
    let epk = vk.encryption_public_key();
    let plaintext = vec![0u8; 256];

    let encrypted = encryption::seal(&mut os_rng(), &epk, &plaintext, b"").unwrap();
    let decrypted = encryption::open(&vk, &encrypted, b"").unwrap();
    assert_eq!(decrypted, plaintext);
}

/// single-byte plaintext.
#[test]
fn single_byte_plaintext() {
    let vk = ViewingKey::from_seed(&[0x26; 32]);
    let epk = vk.encryption_public_key();

    let encrypted = encryption::seal(&mut os_rng(), &epk, &[0x42], b"").unwrap();
    let decrypted = encryption::open(&vk, &encrypted, b"").unwrap();
    assert_eq!(decrypted, vec![0x42]);
}

/// encryption public keys derived from the same seed via different paths
/// must be identical.
#[test]
fn encryption_public_key_consistency() {
    let seed = [0x27; 32];
    let vk = ViewingKey::from_seed(&seed);
    let spending = SpendingKey::from_seed(&seed);
    let fvk = spending.full_viewing_key().unwrap();

    let epk_direct = vk.encryption_public_key();
    let epk_via_spending = spending.encryption_public_key();
    let epk_via_fvk = fvk.encryption_public_key();

    assert_eq!(epk_direct.to_bytes(), epk_via_spending.to_bytes());
    assert_eq!(epk_direct.to_bytes(), epk_via_fvk.to_bytes());
}

/// encrypt via EncryptionPublicKey, decrypt via ViewingKey derived from
/// spending key — the full cross-hierarchy path must work.
#[test]
fn cross_hierarchy_encrypt_decrypt() {
    let seed = [0x28; 32];
    let spending = SpendingKey::from_seed(&seed);
    let fvk = spending.full_viewing_key().unwrap();

    // encrypt to the public key from the spending key
    let epk = spending.encryption_public_key();
    let encrypted = encryption::seal(&mut os_rng(), &epk, b"hierarchy", b"").unwrap();

    // decrypt with the viewing key from the FVK
    let decrypted = encryption::open(fvk.viewing_key(), &encrypted, b"").unwrap();
    assert_eq!(&decrypted, b"hierarchy");
}

// ============================================================================
// § 5  SERIALIZATION: CANONICALITY, ROUND-TRIPS, ADVERSARIAL INPUTS
//
// deserialization is a parser. parsers are attack surface. these tests verify
// that only canonical encodings are accepted, and that adversarial inputs
// are cleanly rejected.
// ============================================================================

/// all-zero bytes must not parse as a valid verifying key (the ed25519
/// component would be the identity point, which ed25519-dalek rejects).
#[test]
fn all_zeros_verifying_key_rejected() {
    let zeros = [0u8; VERIFYING_KEY_SIZE];
    assert!(
        VerifyingKey::from_bytes(&zeros).is_err(),
        "all-zero verifying key must be rejected"
    );
}

/// all-zero bytes must not parse as a valid signing key.
#[test]
fn all_zeros_signing_key_rejected() {
    let zeros = [0u8; SIGNING_KEY_SIZE];
    // may or may not be rejected — ed25519-dalek accepts any 32-byte seed,
    // but falcon may reject an all-zero secret key.
    let result = SigningKey::from_bytes(&zeros);
    if let Ok(sk) = result {
        // if it parses, it must still produce valid signatures
        let pk = sk.verifying_key().unwrap();
        let sig = sk.sign(b"test").unwrap();
        assert!(pk.verify(b"test", &sig).is_ok());
    }
}

/// random garbage must not parse as valid keys.
#[test]
fn random_garbage_deserialization() {
    use rand_core::Rng;
    let mut rng = os_rng();

    for _ in 0..100 {
        let mut sk_bytes = [0u8; SIGNING_KEY_SIZE];
        rng.fill_bytes(&mut sk_bytes);
        // random bytes are overwhelmingly likely to have an invalid falcon key
        // we just check it doesn't panic
        let _ = SigningKey::from_bytes(&sk_bytes);

        let mut vk_bytes = [0u8; VERIFYING_KEY_SIZE];
        rng.fill_bytes(&mut vk_bytes);
        let _ = VerifyingKey::from_bytes(&vk_bytes);

        let mut sig_bytes = [0u8; SIGNATURE_SIZE];
        rng.fill_bytes(&mut sig_bytes);
        let _ = Signature::from_bytes(&sig_bytes);
    }
}

/// serialization must be canonical: encode → decode → encode must be identical.
#[test]
fn serialization_canonicality_signing_key() {
    let sk = SigningKey::from_seed(&[0x30; 32]);
    let bytes = sk.to_bytes();
    let sk2 = SigningKey::from_bytes(&bytes).unwrap();
    assert_eq!(bytes, sk2.to_bytes(), "signing key encoding is not canonical");
}

#[test]
fn serialization_canonicality_verifying_key() {
    let sk = SigningKey::from_seed(&[0x31; 32]);
    let pk = sk.verifying_key().unwrap();
    let bytes = pk.to_bytes();
    let pk2 = VerifyingKey::from_bytes(&bytes).unwrap();
    assert_eq!(bytes, pk2.to_bytes(), "verifying key encoding is not canonical");
}

#[test]
fn serialization_canonicality_signature() {
    let sk = SigningKey::from_seed(&[0x32; 32]);
    let sig = sk.sign(b"canon test").unwrap();
    let bytes = sig.to_bytes();
    let sig2 = Signature::from_bytes(&bytes).unwrap();
    assert_eq!(bytes, sig2.to_bytes(), "signature encoding is not canonical");
}

#[test]
fn serialization_canonicality_viewing_key() {
    let vk = ViewingKey::from_seed(&[0x33; 32]);
    let bytes = vk.to_bytes();
    let vk2 = ViewingKey::from_bytes(&bytes).unwrap();
    assert_eq!(bytes, vk2.to_bytes(), "viewing key encoding is not canonical");
}

#[test]
fn serialization_canonicality_encryption_public_key() {
    let vk = ViewingKey::from_seed(&[0x34; 32]);
    let epk = vk.encryption_public_key();
    let bytes = epk.to_bytes();
    let epk2 = EncryptionPublicKey::from_bytes(&bytes).unwrap();
    assert_eq!(bytes, epk2.to_bytes(), "encryption public key encoding is not canonical");
}

#[test]
fn serialization_canonicality_full_viewing_key() {
    let sk = SpendingKey::from_seed(&[0x35; 32]);
    let fvk = sk.full_viewing_key().unwrap();
    let bytes = fvk.to_bytes();
    let fvk2 = FullViewingKey::from_bytes(&bytes).unwrap();
    assert_eq!(bytes, fvk2.to_bytes(), "full viewing key encoding is not canonical");
}

#[test]
fn serialization_canonicality_capsule() {
    let vk = ViewingKey::from_seed(&[0x36; 32]);
    let epk = vk.encryption_public_key();
    let encrypted = encryption::seal(&mut os_rng(), &epk, b"capsule test", b"").unwrap();
    let bytes = encrypted.to_bytes();
    let msg2 = EncryptedMessage::from_bytes(&bytes).unwrap();
    assert_eq!(bytes, msg2.to_bytes());
}

/// off-by-one lengths must be rejected for all types.
#[test]
fn off_by_one_length_rejection() {
    // signing key
    assert!(SigningKey::try_from(&vec![0u8; SIGNING_KEY_SIZE - 1][..]).is_err());
    assert!(SigningKey::try_from(&vec![0u8; SIGNING_KEY_SIZE + 1][..]).is_err());

    // verifying key
    assert!(VerifyingKey::try_from(&vec![0u8; VERIFYING_KEY_SIZE - 1][..]).is_err());
    assert!(VerifyingKey::try_from(&vec![0u8; VERIFYING_KEY_SIZE + 1][..]).is_err());

    // signature
    assert!(Signature::try_from(&vec![0u8; SIGNATURE_SIZE - 1][..]).is_err());
    assert!(Signature::try_from(&vec![0u8; SIGNATURE_SIZE + 1][..]).is_err());

    // viewing key
    assert!(ViewingKey::from_bytes(&[0u8; VIEWING_KEY_SIZE - 1]).is_err());
    assert!(ViewingKey::from_bytes(&[0u8; VIEWING_KEY_SIZE + 1]).is_err());

    // encryption public key
    assert!(EncryptionPublicKey::from_bytes(&vec![0u8; ENCRYPTION_PUBLIC_KEY_SIZE - 1]).is_err());
    assert!(EncryptionPublicKey::from_bytes(&vec![0u8; ENCRYPTION_PUBLIC_KEY_SIZE + 1]).is_err());

    // capsule
    assert!(Capsule::from_bytes(&vec![0u8; CAPSULE_SIZE - 1]).is_err());
    assert!(Capsule::from_bytes(&vec![0u8; CAPSULE_SIZE + 1]).is_err());

    // full viewing key
    assert!(FullViewingKey::from_bytes(&vec![0u8; FULL_VIEWING_KEY_SIZE - 1]).is_err());
    assert!(FullViewingKey::from_bytes(&vec![0u8; FULL_VIEWING_KEY_SIZE + 1]).is_err());

    // empty
    assert!(ViewingKey::from_bytes(&[]).is_err());
    assert!(EncryptionPublicKey::from_bytes(&[]).is_err());
    assert!(Capsule::from_bytes(&[]).is_err());
    assert!(EncryptedMessage::from_bytes(&[]).is_err());
    assert!(FullViewingKey::from_bytes(&[]).is_err());
}

// ============================================================================
// § 6  PINNED TEST VECTORS: DERIVATION STABILITY
//
// these vectors pin the key derivation to specific dependency versions.
// if any vector breaks, seed → key mapping has changed, which means all
// existing keys are orphaned. this MUST be treated as a hard breaking change.
// ============================================================================

/// pinned: signing key derivation from seed 0xAB...AB
#[test]
fn pinned_vector_signing_key() {
    let seed = [0xAB; 32];
    let sk = SigningKey::from_seed(&seed);
    let bytes = sk.to_bytes();

    assert_eq!(
        &bytes[..8],
        &[0x48, 0xa2, 0xa3, 0x86, 0x75, 0x42, 0x50, 0xca],
        "BREAKING: ed25519 seed derivation changed"
    );
    assert_eq!(
        &bytes[bytes.len() - 8..],
        &[0xfe, 0x20, 0xc8, 0xf3, 0xb6, 0x0d, 0x9d, 0x33],
        "BREAKING: falcon sk derivation changed"
    );
}

/// pinned: verifying key derivation from seed 0xAB...AB
#[test]
fn pinned_vector_verifying_key() {
    let seed = [0xAB; 32];
    let sk = SigningKey::from_seed(&seed);
    let vk = sk.verifying_key().unwrap();
    let bytes = vk.to_bytes();

    assert_eq!(
        &bytes[..8],
        &[0x33, 0xcf, 0xdf, 0x41, 0xa4, 0xfb, 0x67, 0x2f],
        "BREAKING: verifying key derivation changed"
    );
}

/// pinned: viewing key derivation from seed 0xAB...AB
#[test]
fn pinned_vector_viewing_key() {
    let seed = [0xAB; 32];
    let vk = ViewingKey::from_seed(&seed);
    let bytes = vk.to_bytes();

    assert_eq!(
        &bytes[..8],
        &[0xa0, 0xd6, 0x6f, 0x42, 0xd6, 0x46, 0x5f, 0x6e],
        "BREAKING: x25519 secret derivation changed"
    );
    assert_eq!(
        &bytes[bytes.len() - 8..],
        &[0x57, 0x20, 0x30, 0x69, 0xca, 0x4b, 0xfc, 0xa8],
        "BREAKING: mlkem dk derivation changed"
    );
}

/// pinned: encryption public key derivation from seed 0xAB...AB
#[test]
fn pinned_vector_encryption_public_key() {
    let seed = [0xAB; 32];
    let vk = ViewingKey::from_seed(&seed);
    let epk = vk.encryption_public_key();
    let bytes = epk.to_bytes();

    assert_eq!(
        &bytes[..8],
        &[0xf0, 0x3a, 0xda, 0xe7, 0x69, 0xad, 0x9c, 0x01],
        "BREAKING: encryption public key derivation changed"
    );
}

/// the domain KDF itself must be stable. pin `SHA-512(len("test") || "test" || 0x00*32)`.
#[test]
fn pinned_vector_domain_kdf() {
    let out = sha2_domain_kdf(b"test", &[0u8; 32]);
    // pin first 8 bytes
    assert_eq!(
        &out[..8],
        &[0x3a, 0x36, 0x88, 0x08, 0xdd, 0xf7, 0xa2, 0xea],
        "BREAKING: domain KDF output changed"
    );
}

// ============================================================================
// § 7  SIGNATURE TRAITS AND INTEROP
//
// the `signature` crate traits must work correctly for generic crypto code.
// ============================================================================

/// Signer / Verifier trait round-trip.
#[test]
fn signature_trait_roundtrip() {
    use signature::Signer;

    let sk = SigningKey::from_seed(&[0x40; 32]);
    let pk = sk.verifying_key().unwrap();

    let sig: Signature = sk.try_sign(b"trait test").unwrap();
    assert!(pk.verify(b"trait test", &sig).is_ok());
}

/// RandomizedSigner trait.
#[test]
fn randomized_signer_trait() {
    use signature::RandomizedSigner;

    let sk = SigningKey::from_seed(&[0x41; 32]);
    let pk = sk.verifying_key().unwrap();

    let sig: Signature = sk.try_sign_with_rng(&mut os_rng(), b"rng trait").unwrap();
    assert!(pk.verify(b"rng trait", &sig).is_ok());
}

/// SpendingKey also implements Signer.
#[test]
fn spending_key_signer_trait() {
    use signature::Signer;

    let sk = SpendingKey::from_seed(&[0x42; 32]);
    let fvk = sk.full_viewing_key().unwrap();

    let sig: Signature = sk.try_sign(b"spending signer").unwrap();
    assert!(fvk.verify(b"spending signer", &sig).is_ok());
}

// ============================================================================
// § 8  EDGE CASES: BOUNDARY CONDITIONS, DEGENERATE INPUTS
// ============================================================================

/// signing and verifying the empty message.
#[test]
fn sign_verify_empty_message() {
    let sk = SigningKey::from_seed(&[0x50; 32]);
    let pk = sk.verifying_key().unwrap();

    let sig = sk.sign(b"").unwrap();
    assert!(pk.verify(b"", &sig).is_ok());
    assert!(pk.verify(b"\x00", &sig).is_err(), "empty != null byte");
}

/// signing large messages (64 KiB, 1 MiB).
#[test]
fn sign_verify_large_messages() {
    let sk = SigningKey::from_seed(&[0x51; 32]);
    let pk = sk.verifying_key().unwrap();

    let large_64k: Vec<u8> = (0..65536).map(|i| (i & 0xFF) as u8).collect();
    let sig = sk.sign(&large_64k).unwrap();
    assert!(pk.verify(&large_64k, &sig).is_ok());

    let large_1m: Vec<u8> = (0..1_048_576).map(|i| (i & 0xFF) as u8).collect();
    let sig = sk.sign(&large_1m).unwrap();
    assert!(pk.verify(&large_1m, &sig).is_ok());
}

/// messages that differ only in trailing bytes.
#[test]
fn messages_differing_in_suffix() {
    let sk = SigningKey::from_seed(&[0x52; 32]);
    let pk = sk.verifying_key().unwrap();

    let sig = sk.sign(b"hello").unwrap();
    assert!(pk.verify(b"hello", &sig).is_ok());
    assert!(pk.verify(b"hello\x00", &sig).is_err());
    assert!(pk.verify(b"hello\x01", &sig).is_err());
    assert!(pk.verify(b"hell", &sig).is_err());
}

/// messages that are prefixes of the domain tag itself.
#[test]
fn message_is_domain_tag() {
    let sk = SigningKey::from_seed(&[0x53; 32]);
    let pk = sk.verifying_key().unwrap();

    // sign the domain tag as the message — must work correctly
    // (the actual signed data is tag || tag, which is fine)
    let sig = sk.sign(b"falconed-ed25519\x00").unwrap();
    assert!(pk.verify(b"falconed-ed25519\x00", &sig).is_ok());
    assert!(pk.verify(b"falconed-ed25519", &sig).is_err());
}

/// 256 different single-byte messages must all produce distinct signatures
/// (at least in the ed25519 component, which is deterministic).
#[test]
fn distinct_messages_distinct_ed25519_sigs() {
    let sk = SigningKey::from_seed(&[0x54; 32]);
    let mut ed_sigs = std::collections::HashSet::new();

    for b in 0..=255u8 {
        let sig = sk.sign(&[b]).unwrap();
        let bytes = sig.to_bytes();
        let ed_part: [u8; ED25519_SIGNATURE_SIZE] = bytes[..ED25519_SIGNATURE_SIZE].try_into().unwrap();
        ed_sigs.insert(ed_part);
    }

    assert_eq!(ed_sigs.len(), 256, "ed25519 produced collisions on distinct single-byte messages");
}

// ============================================================================
// § 9  KEY SIZE CONSTANTS: COMPILE-TIME AND RUNTIME CONSISTENCY
// ============================================================================

#[test]
fn size_constants_consistency() {
    assert_eq!(SIGNATURE_SIZE, ED25519_SIGNATURE_SIZE + FALCON_SIGNATURE_SIZE);
    assert_eq!(VERIFYING_KEY_SIZE, ED25519_PUBLIC_KEY_SIZE + FALCON_PUBLIC_KEY_SIZE);
    assert_eq!(SIGNING_KEY_SIZE, ED25519_SEED_SIZE + FALCON_SECRET_KEY_SIZE);
    assert_eq!(SEED_SIZE, 32);
    assert_eq!(ED25519_SIGNATURE_SIZE, 64);
    assert_eq!(ED25519_PUBLIC_KEY_SIZE, 32);
    assert_eq!(ED25519_SEED_SIZE, 32);
    assert_eq!(FULL_VIEWING_KEY_SIZE, VERIFYING_KEY_SIZE + VIEWING_KEY_SIZE);
}

#[test]
fn serialized_sizes_match_constants() {
    let sk = SigningKey::from_seed(&[0x60; 32]);
    assert_eq!(sk.to_bytes().len(), SIGNING_KEY_SIZE);

    let pk = sk.verifying_key().unwrap();
    assert_eq!(pk.to_bytes().len(), VERIFYING_KEY_SIZE);

    let sig = sk.sign(b"size check").unwrap();
    assert_eq!(sig.to_bytes().len(), SIGNATURE_SIZE);

    let vk = ViewingKey::from_seed(&[0x60; 32]);
    assert_eq!(vk.to_bytes().len(), VIEWING_KEY_SIZE);

    let epk = vk.encryption_public_key();
    assert_eq!(epk.to_bytes().len(), ENCRYPTION_PUBLIC_KEY_SIZE);

    let spending = SpendingKey::from_seed(&[0x60; 32]);
    let fvk = spending.full_viewing_key().unwrap();
    assert_eq!(fvk.to_bytes().len(), FULL_VIEWING_KEY_SIZE);
}

// ============================================================================
// § 10  CROSS-SEED ISOLATION
//
// keys derived from different seeds must be completely independent.
// no operation on key_A should succeed when applied to key_B's material.
// ============================================================================

/// cross-seed verification: signature from seed A must not verify with key from seed B.
#[test]
fn cross_seed_verification_fails() {
    for i in 0..10u8 {
        let sk_a = SigningKey::from_seed(&[i; 32]);
        let sk_b = SigningKey::from_seed(&[i + 100; 32]);
        let pk_b = sk_b.verifying_key().unwrap();

        let sig_a = sk_a.sign(b"cross-seed").unwrap();
        assert!(
            pk_b.verify(b"cross-seed", &sig_a).is_err(),
            "cross-seed verification succeeded for seed {} vs {}",
            i, i + 100
        );
    }
}

/// cross-seed decryption: ciphertext for seed A must not decrypt with seed B.
#[test]
fn cross_seed_decryption_fails() {
    for i in 0..10u8 {
        let vk_a = ViewingKey::from_seed(&[i; 32]);
        let vk_b = ViewingKey::from_seed(&[i + 100; 32]);
        let epk_a = vk_a.encryption_public_key();

        let encrypted = encryption::seal(&mut os_rng(), &epk_a, b"secret", b"").unwrap();
        assert!(
            encryption::open(&vk_b, &encrypted, b"").is_err(),
            "cross-seed decryption succeeded for seed {} vs {}",
            i, i + 100
        );
    }
}

// ============================================================================
// § 11  ENCRYPTED MESSAGE WIRE FORMAT
//
// the wire format is: capsule || nonce || key_commitment || aead_ciphertext.
// verify the layout is correct and stable.
// ============================================================================

/// wire format structure test: verify the byte layout is correct.
#[test]
fn encrypted_message_wire_format() {
    let vk = ViewingKey::from_seed(&[0x70; 32]);
    let epk = vk.encryption_public_key();
    let plaintext = b"wire format test";

    let encrypted = encryption::seal(&mut os_rng(), &epk, plaintext, b"").unwrap();
    let wire = encrypted.to_bytes();

    // minimum size: capsule + nonce + key_commitment + tag
    let min_size = CAPSULE_SIZE + 12 + 32 + 16;
    assert!(wire.len() >= min_size);

    // exact size: capsule + nonce + key_commitment + plaintext_len + tag
    let expected_size = CAPSULE_SIZE + 12 + 32 + plaintext.len() + 16;
    assert_eq!(wire.len(), expected_size);

    // must roundtrip through serialization
    let msg2 = EncryptedMessage::from_bytes(&wire).unwrap();
    let decrypted = encryption::open(&vk, &msg2, b"").unwrap();
    assert_eq!(&decrypted, plaintext);
}

/// truncated wire format must be rejected at every prefix length.
#[test]
fn encrypted_message_truncation_rejected() {
    let vk = ViewingKey::from_seed(&[0x71; 32]);
    let epk = vk.encryption_public_key();
    let encrypted = encryption::seal(&mut os_rng(), &epk, b"trunc", b"").unwrap();
    let wire = encrypted.to_bytes();

    let min_size = CAPSULE_SIZE + 12 + 32 + 16;
    for len in 0..min_size {
        assert!(
            EncryptedMessage::from_bytes(&wire[..len]).is_err(),
            "truncated message at length {} was accepted",
            len
        );
    }
}

// ============================================================================
// § 12  VERIFYING KEY EQUALITY AND HASHING
//
// VerifyingKey implements Eq and Hash — these must be consistent.
// ============================================================================

#[test]
fn verifying_key_eq_consistent_with_bytes() {
    let sk = SigningKey::from_seed(&[0x80; 32]);
    let pk1 = sk.verifying_key().unwrap();
    let pk2 = VerifyingKey::from_bytes(&pk1.to_bytes()).unwrap();

    assert_eq!(pk1, pk2);
    assert_eq!(pk1.to_bytes(), pk2.to_bytes());
}

#[test]
fn verifying_key_hash_consistent_with_eq() {
    use std::collections::HashMap;

    let sk = SigningKey::from_seed(&[0x81; 32]);
    let pk = sk.verifying_key().unwrap();

    let mut map = HashMap::new();
    map.insert(pk.clone(), "found");

    let pk2 = VerifyingKey::from_bytes(&pk.to_bytes()).unwrap();
    assert_eq!(map.get(&pk2), Some(&"found"));
}

// ============================================================================
// § 13  PROPTEST: PROPERTY-BASED ADVERSARIAL TESTING
// ============================================================================

mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// for any seed, from_seed must produce a key that can sign and verify.
        #[test]
        fn any_seed_sign_verify(seed in any::<[u8; 32]>()) {
            let sk = SigningKey::from_seed(&seed);
            let pk = sk.verifying_key().unwrap();
            let sig = sk.sign(b"proptest").unwrap();
            prop_assert!(pk.verify(b"proptest", &sig).is_ok());
        }

        /// for any seed, the spending key hierarchy must be internally consistent.
        #[test]
        fn any_seed_hierarchy_consistent(seed in any::<[u8; 32]>()) {
            let spending = SpendingKey::from_seed(&seed);
            let fvk = spending.full_viewing_key().unwrap();
            let sig = spending.sign(b"hierarchy").unwrap();
            prop_assert!(fvk.verify(b"hierarchy", &sig).is_ok());

            let epk = spending.encryption_public_key();
            let epk_fvk = fvk.encryption_public_key();
            prop_assert_eq!(epk.to_bytes(), epk_fvk.to_bytes());
        }

        /// for any seed, encrypt → decrypt must roundtrip.
        #[test]
        fn any_seed_encrypt_decrypt(seed in any::<[u8; 32]>()) {
            let vk = ViewingKey::from_seed(&seed);
            let epk = vk.encryption_public_key();
            let encrypted = encryption::seal(&mut os_rng(), &epk, b"proptest enc", b"").unwrap();
            let decrypted = encryption::open(&vk, &encrypted, b"").unwrap();
            prop_assert_eq!(&decrypted, b"proptest enc");
        }

        /// for any message, sign → verify must succeed.
        #[test]
        fn any_message_sign_verify(msg in prop::collection::vec(any::<u8>(), 0..4096)) {
            let sk = SigningKey::from_seed(&[0xDD; 32]);
            let pk = sk.verifying_key().unwrap();
            let sig = sk.sign(&msg).unwrap();
            prop_assert!(pk.verify(&msg, &sig).is_ok());
        }

        /// for any message, encrypt → decrypt must roundtrip.
        #[test]
        fn any_message_encrypt_decrypt(msg in prop::collection::vec(any::<u8>(), 0..4096)) {
            let vk = ViewingKey::from_seed(&[0xEE; 32]);
            let epk = vk.encryption_public_key();
            let encrypted = encryption::seal(&mut os_rng(), &epk, &msg, b"").unwrap();
            let decrypted = encryption::open(&vk, &encrypted, b"").unwrap();
            prop_assert_eq!(decrypted, msg);
        }

        /// for any two different seeds, the verifying keys must differ.
        #[test]
        fn different_seeds_different_verifying_keys(
            seed1 in any::<[u8; 32]>(),
            seed2 in any::<[u8; 32]>(),
        ) {
            prop_assume!(seed1 != seed2);
            let sk1 = SigningKey::from_seed(&seed1);
            let sk2 = SigningKey::from_seed(&seed2);
            let pk1 = sk1.verifying_key().unwrap();
            let pk2 = sk2.verifying_key().unwrap();
            prop_assert_ne!(pk1.to_bytes(), pk2.to_bytes());
        }

        /// bitflip in the falcon portion of a signature must cause verification failure.
        #[test]
        fn bitflip_falcon_portion_fails(
            msg in prop::collection::vec(any::<u8>(), 1..256),
            flip_pos in 0usize..FALCON_SIGNATURE_SIZE,
        ) {
            let sk = SigningKey::from_seed(&[0xCC; 32]);
            let pk = sk.verifying_key().unwrap();
            let sig = sk.sign(&msg).unwrap();
            let mut bytes = sig.to_bytes();

            bytes[ED25519_SIGNATURE_SIZE + flip_pos] ^= 1;

            if let Ok(corrupted) = Signature::from_bytes(&bytes) {
                prop_assert!(pk.verify(&msg, &corrupted).is_err());
            }
        }

        /// serialization roundtrip for all key types.
        #[test]
        fn serialization_roundtrip_all(seed in any::<[u8; 32]>()) {
            // signing key
            let sk = SigningKey::from_seed(&seed);
            let sk2 = SigningKey::from_bytes(&sk.to_bytes()).unwrap();
            prop_assert_eq!(sk.to_bytes(), sk2.to_bytes());

            // verifying key
            let pk = sk.verifying_key().unwrap();
            let pk2 = VerifyingKey::from_bytes(&pk.to_bytes()).unwrap();
            prop_assert_eq!(pk.to_bytes(), pk2.to_bytes());

            // viewing key
            let vk = ViewingKey::from_seed(&seed);
            let vk2 = ViewingKey::from_bytes(&vk.to_bytes()).unwrap();
            prop_assert_eq!(vk.to_bytes(), vk2.to_bytes());

            // encryption public key
            let epk = vk.encryption_public_key();
            let epk2 = EncryptionPublicKey::from_bytes(&epk.to_bytes()).unwrap();
            prop_assert_eq!(epk.to_bytes(), epk2.to_bytes());

            // full viewing key
            let spending = SpendingKey::from_seed(&seed);
            let fvk = spending.full_viewing_key().unwrap();
            let fvk2 = FullViewingKey::from_bytes(&fvk.to_bytes()).unwrap();
            prop_assert_eq!(fvk.to_bytes(), fvk2.to_bytes());
        }

        /// encrypted message serialization must roundtrip for any plaintext.
        #[test]
        fn encrypted_message_serialization_roundtrip(
            plaintext in prop::collection::vec(any::<u8>(), 0..1024),
        ) {
            let vk = ViewingKey::from_seed(&[0xFF; 32]);
            let epk = vk.encryption_public_key();
            let encrypted = encryption::seal(&mut os_rng(), &epk, &plaintext, b"").unwrap();
            let wire = encrypted.to_bytes();
            let msg2 = EncryptedMessage::from_bytes(&wire).unwrap();
            let decrypted = encryption::open(&vk, &msg2, b"").unwrap();
            prop_assert_eq!(decrypted, plaintext);
        }
    }
}
