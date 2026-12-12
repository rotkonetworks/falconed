//! regressions from the 2026-12 audit of 7acb321. tests named `fixed_*`
//! failed against that commit; `finding_*` still document an accepted,
//! informational behaviour.

use falconed::encryption::{open, seal, EncryptedMessage, EncryptionPublicKey, ViewingKey};
use falconed::*;

/// rng that returns a fixed byte and counts consumption.
struct ConstRng {
    byte: u8,
    consumed: usize,
}
impl rand_core::TryRng for ConstRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.consumed += 4;
        Ok(u32::from_le_bytes([self.byte; 4]))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.consumed += 8;
        Ok(u64::from_le_bytes([self.byte; 8]))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.consumed += dst.len();
        dst.fill(self.byte);
        Ok(())
    }
}
impl rand_core::TryCryptoRng for ConstRng {}

fn crng(b: u8) -> ConstRng {
    ConstRng {
        byte: b,
        consumed: 0,
    }
}

const FALCON_OFF: usize = ED25519_SIGNATURE_SIZE;

// ---------------------------------------------------------------- combiner

/// M1: both halves sign the whole hybrid key, so a key built from the
/// victim's ed25519 half and an attacker's falcon half (or the reverse) does
/// not accept a mix of their signature halves.
#[test]
fn fixed_component_mix_across_hybrid_keys() {
    let victim = SigningKey::from_seed(&[0x11; 32]);
    let attacker = SigningKey::from_seed(&[0x22; 32]);
    let msg = b"contact card: alice";

    let victim_sig = victim.sign_with_rng(&mut crng(1), msg).unwrap().to_bytes();
    let victim_vk = victim.verifying_key().unwrap().to_bytes();
    let attacker_vk = attacker.verifying_key().unwrap().to_bytes();
    // attacker signs the same message (it knows msg, it is public)
    let attacker_sig = attacker
        .sign_with_rng(&mut crng(2), msg)
        .unwrap()
        .to_bytes();

    let mut mixed_vk = [0u8; VERIFYING_KEY_SIZE];
    mixed_vk[..32].copy_from_slice(&victim_vk[..32]);
    mixed_vk[32..].copy_from_slice(&attacker_vk[32..]);
    let mut mixed_sig = [0u8; SIGNATURE_SIZE];
    mixed_sig[..64].copy_from_slice(&victim_sig[..64]);
    mixed_sig[64..].copy_from_slice(&attacker_sig[64..]);

    let mixed_vk = VerifyingKey::from_bytes(&mixed_vk).unwrap();
    let mixed_sig = Signature::from_bytes(&mixed_sig).unwrap();
    assert!(mixed_vk.verify(msg, &mixed_sig).is_err());

    // and the symmetric case: victim falcon half + attacker ed25519 half
    let mut mixed_vk2 = [0u8; VERIFYING_KEY_SIZE];
    mixed_vk2[..32].copy_from_slice(&attacker_vk[..32]);
    mixed_vk2[32..].copy_from_slice(&victim_vk[32..]);
    let mut mixed_sig2 = [0u8; SIGNATURE_SIZE];
    mixed_sig2[..64].copy_from_slice(&attacker_sig[..64]);
    mixed_sig2[64..].copy_from_slice(&victim_sig[64..]);
    let mixed_vk2 = VerifyingKey::from_bytes(&mixed_vk2).unwrap();
    assert!(mixed_vk2
        .verify(msg, &Signature::from_bytes(&mixed_sig2).unwrap())
        .is_err());
}

/// the bound message both halves sign: `len(ctx) || ctx || vk || msg`
fn bound(ctx: &[u8], vk: &[u8; VERIFYING_KEY_SIZE], msg: &[u8]) -> Vec<u8> {
    let mut b = vec![ctx.len() as u8];
    b.extend_from_slice(ctx);
    b.extend_from_slice(vk);
    b.extend_from_slice(msg);
    b
}

/// the ed25519 half is a plain RFC 8032 signature over the v2 tag and the
/// bound message (context, whole key, message): never over the bare message.
#[test]
fn ed25519_half_is_plain_ed25519_over_tag_bound() {
    use ed25519_dalek::Verifier;
    let sk = SigningKey::from_seed(&[0x33; 32]);
    let msg = b"m";
    let sig = sk.sign_with_rng(&mut crng(0), msg).unwrap().to_bytes();
    let vk = sk.verifying_key().unwrap().to_bytes();
    let ed_vk = ed25519_dalek::VerifyingKey::from_bytes(vk[..32].try_into().unwrap()).unwrap();
    let ed_sig = ed25519_dalek::Signature::from_bytes(sig[..64].try_into().unwrap());
    let mut tagged = b"falconed-ed25519-v2\x00".to_vec();
    tagged.extend_from_slice(&bound(b"", &vk, msg));
    assert!(ed_vk.verify(&tagged, &ed_sig).is_ok());
    assert!(ed_vk.verify(msg, &ed_sig).is_err());
    let mut old = b"falconed-ed25519\x00".to_vec();
    old.extend_from_slice(msg);
    assert!(ed_vk.verify(&old, &ed_sig).is_err());
}

/// the falcon half is a plain FN-DSA signature with ctx "falconed-falcon-v2"
/// over the bound message.
#[test]
fn falcon_half_is_plain_fndsa_with_ctx() {
    use fn_dsa::{DomainContext, VerifyingKey as _, VerifyingKey512, DOMAIN_NONE, HASH_ID_RAW};
    let sk = SigningKey::from_seed(&[0x34; 32]);
    let msg = b"m";
    let sig = sk.sign_with_rng(&mut crng(0), msg).unwrap().to_bytes();
    let vk = sk.verifying_key().unwrap().to_bytes();
    let fvk = VerifyingKey512::decode(&vk[32..]).unwrap();
    let b = bound(b"", &vk, msg);
    assert!(fvk.verify(
        &sig[64..],
        &DomainContext(b"falconed-falcon-v2"),
        &HASH_ID_RAW,
        &b
    ));
    assert!(!fvk.verify(
        &sig[64..],
        &DomainContext(b"falconed-falcon"),
        &HASH_ID_RAW,
        msg
    ));
    assert!(!fvk.verify(&sig[64..], &DOMAIN_NONE, &HASH_ID_RAW, &b));
    assert!(!fvk.verify(
        &sig[64..],
        &DomainContext(b"falconed-ed25519\x00"),
        &HASH_ID_RAW,
        msg
    ));
}

// ------------------------------------------------------------ malleability

/// every single-bit flip anywhere in the 730-byte signature is rejected
/// by verify and verify_fast.
#[test]
fn every_single_bit_flip_rejected() {
    let sk = SigningKey::from_seed(&[0x44; 32]);
    let vk = sk.verifying_key().unwrap();
    let msg = b"bitflip";
    let sig = sk.sign_with_rng(&mut crng(7), msg).unwrap().to_bytes();
    assert!(vk
        .verify(msg, &Signature::from_bytes(&sig).unwrap())
        .is_ok());
    for i in 0..SIGNATURE_SIZE * 8 {
        let mut s = sig;
        s[i / 8] ^= 1 << (i % 8);
        let s = Signature::from_bytes(&s).unwrap();
        assert!(vk.verify(msg, &s).is_err(), "bit {i} accepted by verify");
        assert!(
            vk.verify_fast(msg, &s).is_err(),
            "bit {i} accepted by verify_fast"
        );
    }
}

/// ed25519 S + L (classic malleability) is rejected.
#[test]
fn ed25519_s_plus_l_rejected() {
    let sk = SigningKey::from_seed(&[0x45; 32]);
    let vk = sk.verifying_key().unwrap();
    let msg = b"s+l";
    let mut sig = sk.sign_with_rng(&mut crng(7), msg).unwrap().to_bytes();
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut carry = 0u16;
    for i in 0..32 {
        let v = sig[32 + i] as u16 + L[i] as u16 + carry;
        sig[32 + i] = v as u8;
        carry = v >> 8;
    }
    assert_eq!(carry, 0);
    assert!(vk
        .verify(msg, &Signature::from_bytes(&sig).unwrap())
        .is_err());
}

/// falcon half: wrong header bytes, non-zero padding, and a zeroed half
/// are rejected. the padded 666-byte format has a canonical decoder.
#[test]
fn falcon_noncanonical_encodings_rejected() {
    let sk = SigningKey::from_seed(&[0x46; 32]);
    let vk = sk.verifying_key().unwrap();
    let msg = b"falcon enc";
    let sig = sk.sign_with_rng(&mut crng(7), msg).unwrap().to_bytes();
    assert_eq!(sig[FALCON_OFF], 0x39, "header = 0x30 + logn");
    for hdr in 0u8..=255 {
        if hdr == 0x39 {
            continue;
        }
        let mut s = sig;
        s[FALCON_OFF] = hdr;
        assert!(
            vk.verify(msg, &Signature::from_bytes(&s).unwrap()).is_err(),
            "hdr {hdr:#x}"
        );
    }
    // trailing padding: find the zero tail and set each padding byte non-zero
    let tail_zeros = sig.iter().rev().take_while(|b| **b == 0).count();
    assert!(tail_zeros > 0, "expected zero padding in this signature");
    for k in 1..=tail_zeros {
        let mut s = sig;
        s[SIGNATURE_SIZE - k] = 1;
        assert!(vk.verify(msg, &Signature::from_bytes(&s).unwrap()).is_err());
    }
}

/// non-canonical ed25519 public key encodings (y >= p). records which are
/// accepted by `VerifyingKey::from_bytes`.
#[test]
fn finding_noncanonical_ed25519_pubkey_accepted() {
    let falcon_vk = SigningKey::from_seed(&[0x47; 32])
        .verifying_key()
        .unwrap()
        .to_bytes();
    // p = 2^255 - 19; y + p for y in 0..19 fits in 255 bits.
    let mut accepted = Vec::new();
    for y in 0u8..19 {
        for sign in [0u8, 0x80] {
            let mut enc = [0xffu8; 32];
            enc[0] = 0xed + y; // (p + y) low byte: 0xed + y
            enc[31] = 0x7f | sign;
            let mut vkb = falcon_vk;
            vkb[..32].copy_from_slice(&enc);
            match VerifyingKey::from_bytes(&vkb) {
                Ok(vk) => {
                    // stored and re-serialized in non-canonical form
                    assert_eq!(vk.to_bytes()[..32], enc);
                    accepted.push((y, sign));
                }
                Err(_) => {}
            }
        }
    }
    eprintln!("non-canonical ed25519 A encodings accepted (y, signbit): {accepted:?}");
    assert!(
        !accepted.is_empty(),
        "non-canonical encodings are all rejected"
    );
}

/// small-order ed25519 keys are rejected at parse time.
#[test]
fn small_order_ed25519_pubkeys_rejected() {
    let falcon_vk = SigningKey::from_seed(&[0x47; 32])
        .verifying_key()
        .unwrap()
        .to_bytes();
    let small: [[u8; 32]; 8] = [
        hex32("0100000000000000000000000000000000000000000000000000000000000000"),
        hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        hex32("0000000000000000000000000000000000000000000000000000000000000080"),
        hex32("0000000000000000000000000000000000000000000000000000000000000000"),
        hex32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        hex32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
        hex32("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
        hex32("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
    ];
    for s in small {
        let mut vkb = falcon_vk;
        vkb[..32].copy_from_slice(&s);
        assert!(VerifyingKey::from_bytes(&vkb).is_err());
    }
    // non-canonical small order (y = p+1 -> identity; y = p -> order 4)
    for s in [
        hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    ] {
        let mut vkb = falcon_vk;
        vkb[..32].copy_from_slice(&s);
        assert!(VerifyingKey::from_bytes(&vkb).is_err());
    }
}

fn hex32(s: &str) -> [u8; 32] {
    let mut o = [0u8; 32];
    for i in 0..32 {
        o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    o
}

/// falcon verifying key: bad header and out-of-range coefficient rejected.
#[test]
fn falcon_pubkey_noncanonical_rejected() {
    let vk = SigningKey::from_seed(&[0x48; 32])
        .verifying_key()
        .unwrap()
        .to_bytes();
    assert_eq!(vk[32], 0x09);
    for hdr in 0u8..=255 {
        if hdr == 0x09 {
            continue;
        }
        let mut b = vk;
        b[32] = hdr;
        assert!(VerifyingKey::from_bytes(&b).is_err());
    }
    // first 14-bit coefficient = 0x3fff >= q = 12289
    let mut b = vk;
    b[33] = 0xff;
    b[34] |= 0x3f;
    assert!(VerifyingKey::from_bytes(&b).is_err());
    // exactly q
    let mut b = vk;
    b[33] = 0x01; // q = 0x3001, little-endian 14-bit packing
    b[34] = (b[34] & 0xc0) | 0x30;
    assert!(VerifyingKey::from_bytes(&b).is_err());
}

// --------------------------------------------------------- signing key I/O

/// documented wire sizes vs actual.
#[test]
fn fixed_documented_signing_key_size() {
    eprintln!(
        "FALCON_SECRET_KEY_SIZE={} SIGNING_KEY_SIZE={} VERIFYING_KEY_SIZE={} SIGNATURE_SIZE={}",
        FALCON_SECRET_KEY_SIZE, SIGNING_KEY_SIZE, VERIFYING_KEY_SIZE, SIGNATURE_SIZE
    );
    assert_eq!(VERIFYING_KEY_SIZE, 929);
    assert_eq!(SIGNATURE_SIZE, 730);
    // the docs now say 1345 and 1377 too
    assert_eq!(FALCON_SECRET_KEY_SIZE, 1345);
    assert_eq!(SIGNING_KEY_SIZE, 1377);
}

/// L1: `SigningKey::from_bytes` refuses a key whose embedded verifying-key
/// hash is wrong (it signs a probe and checks it), instead of accepting a key
/// that signs garbage.
#[test]
fn fixed_from_bytes_refuses_inconsistent_key_hash() {
    let sk = SigningKey::from_seed(&[0x55; 32]);
    let mut b = sk.to_bytes();
    let n = b.len();
    b[n - 1] ^= 1; // inside the trailing 64-byte H(vk)
    assert!(SigningKey::from_bytes(&b).is_err());
    // the untouched key still round-trips
    assert!(SigningKey::from_bytes(&sk.to_bytes()).is_ok());
}

/// L1: a key with a zeroed F used to decode and sign an all-zero falcon half
/// (fn-dsa's failure was discarded); now `from_bytes` refuses it, and a
/// signing failure is an error.
#[test]
fn fixed_sign_failure_is_not_ignored() {
    let sk = SigningKey::from_seed(&[0x56; 32]);
    let mut b = sk.to_bytes();
    // layout: ed seed (32) | hdr (1) | f (384) | g (384) | F (512) | H(vk) (64)
    let big_f_off = 32 + 1 + 384 + 384;
    for x in b[big_f_off..big_f_off + 512].iter_mut() {
        *x = 0;
    }
    assert!(SigningKey::from_bytes(&b).is_err());
}

// ----------------------------------------------------------------- rng use

/// sign_with_rng draws exactly 40 bytes; fn-dsa hedges them with
/// H(f,g) and mu, so a constant rng gives deterministic signatures:
/// same message -> identical signature; different message -> different nonce.
#[test]
fn rng_consumption_and_constant_rng_behaviour() {
    let sk = SigningKey::from_seed(&[0x66; 32]);
    let vk = sk.verifying_key().unwrap();
    let mut r = crng(0);
    let a1 = sk.sign_with_rng(&mut r, b"A").unwrap();
    eprintln!("rng bytes consumed by one sign_with_rng: {}", r.consumed);
    assert_eq!(r.consumed, 40);
    let a2 = sk.sign_with_rng(&mut crng(0), b"A").unwrap();
    let b1 = sk.sign_with_rng(&mut crng(0), b"B").unwrap();
    assert_eq!(
        a1.to_bytes(),
        a2.to_bytes(),
        "constant rng => deterministic"
    );
    let (a, b) = (a1.to_bytes(), b1.to_bytes());
    assert_ne!(a[65..105], b[65..105], "nonce differs across messages");
    assert!(vk.verify(b"A", &a1).is_ok());
    assert!(vk.verify(b"B", &b1).is_ok());
    // a different key with the same constant rng and message: different nonce
    let sk2 = SigningKey::from_seed(&[0x67; 32]);
    let c = sk2.sign_with_rng(&mut crng(0), b"A").unwrap().to_bytes();
    assert_ne!(a[65..105], c[65..105]);
}

/// F: seal has no hedging. a repeating rng yields the same capsule, AEAD key
/// and nonce for two messages to the same recipient: keystream reuse.
#[test]
fn finding_seal_with_repeating_rng_reuses_key_and_nonce() {
    let vk = ViewingKey::from_seed(&[0x77; 32]);
    let epk = vk.encryption_public_key();
    let p1 = b"attack at dawn!!";
    let p2 = b"retreat at noon.";
    let c1 = seal(&mut crng(9), &epk, p1, b"").unwrap().to_bytes();
    let c2 = seal(&mut crng(9), &epk, p2, b"").unwrap().to_bytes();
    let hdr = CAPSULE_SIZE + 12 + 32;
    assert_eq!(
        c1[..CAPSULE_SIZE + 12],
        c2[..CAPSULE_SIZE + 12],
        "same capsule and nonce"
    );
    assert_eq!(
        c1[CAPSULE_SIZE + 12..hdr],
        c2[CAPSULE_SIZE + 12..hdr],
        "same commitment"
    );
    let x: Vec<u8> = (0..p1.len()).map(|i| c1[hdr + i] ^ c2[hdr + i]).collect();
    let px: Vec<u8> = (0..p1.len()).map(|i| p1[i] ^ p2[i]).collect();
    assert_eq!(x, px, "ciphertext xor == plaintext xor");
}

// --------------------------------------------------------------------- kem

/// F: EncryptionPublicKey::from_bytes accepts small-order / zero x25519
/// points (the ed25519 side rejects the equivalent at parse time). seal
/// then fails with EncryptionFailed.
#[test]
fn finding_small_order_x25519_public_key_accepted_at_parse() {
    let epk = ViewingKey::from_seed(&[0x78; 32])
        .encryption_public_key()
        .to_bytes();
    for pt in [[0u8; 32], {
        let mut o = [0u8; 32];
        o[0] = 1;
        o
    }] {
        let mut b = epk;
        b[..32].copy_from_slice(&pt);
        let k = EncryptionPublicKey::from_bytes(&b).expect("accepted at parse");
        assert_eq!(
            seal(&mut crng(1), &k, b"x", b"").err(),
            Some(Error::EncryptionFailed)
        );
    }
}

/// capsule with small-order ephemeral -> DecryptionFailed, no panic.
/// mutated ml-kem ciphertext -> implicit rejection -> DecryptionFailed.
#[test]
fn malformed_capsules_fail_closed() {
    let vk = ViewingKey::from_seed(&[0x79; 32]);
    let epk = vk.encryption_public_key();
    let ct = seal(&mut crng(5), &epk, b"hello", b"aad")
        .unwrap()
        .to_bytes();
    let mut z = ct.clone();
    for x in z[..32].iter_mut() {
        *x = 0;
    }
    let m = EncryptedMessage::from_bytes(&z).unwrap();
    assert_eq!(open(&vk, &m, b"aad"), Err(Error::DecryptionFailed));
    // every byte of the message, one bit flip each
    for i in 0..ct.len() {
        let mut t = ct.clone();
        t[i] ^= 0x10;
        let m = EncryptedMessage::from_bytes(&t).unwrap();
        assert_eq!(
            open(&vk, &m, b"aad"),
            Err(Error::DecryptionFailed),
            "byte {i}"
        );
    }
    // all-ones ml-kem ciphertext (non-reduced coefficients), all-zero message
    let mut t = ct.clone();
    for x in t[32..CAPSULE_SIZE].iter_mut() {
        *x = 0xff;
    }
    assert!(open(&vk, &EncryptedMessage::from_bytes(&t).unwrap(), b"aad").is_err());
    let zeros = vec![0u8; ct.len()];
    assert!(open(&vk, &EncryptedMessage::from_bytes(&zeros).unwrap(), b"aad").is_err());
    // truncations never panic
    for l in 0..ct.len() {
        if let Ok(m) = EncryptedMessage::from_bytes(&ct[..l]) {
            assert!(open(&vk, &m, b"aad").is_err());
        }
    }
}

/// all-zero viewing key bytes parse fine (no validation possible / done).
#[test]
fn viewing_key_all_zero_accepted() {
    assert!(ViewingKey::from_bytes(&[0u8; VIEWING_KEY_SIZE]).is_ok());
}

/// x25519 public key non-canonical encodings (high bit set, u >= p) are
/// accepted by from_bytes but the combiner hashes the bytes as given, so the
/// same point under two encodings yields different shared secrets / fails.
#[test]
fn x25519_high_bit_ephemeral_is_not_malleable() {
    let vk = ViewingKey::from_seed(&[0x7a; 32]);
    let epk = vk.encryption_public_key();
    let ct = seal(&mut crng(5), &epk, b"hello", b"").unwrap().to_bytes();
    let mut t = ct.clone();
    t[31] ^= 0x80; // x25519 ignores the top bit: same DH output
    let m = EncryptedMessage::from_bytes(&t).unwrap();
    assert_eq!(open(&vk, &m, b""), Err(Error::DecryptionFailed));
}

// ------------------------------------------------------------- derivation

/// the falcon keygen seed is SHA-512(SHA-512(0x0f || "falconed-falcon" || seed) || le64(0))[..32].
/// only 32 bytes of the stream are ever consumed, so counter never exceeds 0.
#[test]
fn falcon_seed_stream_definition() {
    use fn_dsa::{KeyPairGenerator, KeyPairGenerator512, FN_DSA_LOGN_512};
    use sha2::{Digest, Sha512};
    struct Fixed([u8; 32], usize);
    impl rand_core_06::RngCore for Fixed {
        fn next_u32(&mut self) -> u32 {
            unreachable!()
        }
        fn next_u64(&mut self) -> u64 {
            unreachable!()
        }
        fn fill_bytes(&mut self, d: &mut [u8]) {
            assert_eq!(d.len(), 32);
            assert_eq!(self.1, 0, "keygen drew more than once");
            self.1 += 1;
            d.copy_from_slice(&self.0);
        }
        fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), rand_core_06::Error> {
            self.fill_bytes(d);
            Ok(())
        }
    }
    impl rand_core_06::CryptoRng for Fixed {}

    for s in [[0xABu8; 32], [0u8; 32], [0xff; 32]] {
        let k = Sha512::new()
            .chain_update([15u8])
            .chain_update(b"falconed-falcon")
            .chain_update(s)
            .finalize();
        let blk = Sha512::new()
            .chain_update(k)
            .chain_update(0u64.to_le_bytes())
            .finalize();
        let mut fs = [0u8; 32];
        fs.copy_from_slice(&blk[..32]);
        let mut sk = [0u8; FALCON_SECRET_KEY_SIZE];
        let mut pk = [0u8; FALCON_PUBLIC_KEY_SIZE];
        KeyPairGenerator512::default().keygen(FN_DSA_LOGN_512, &mut Fixed(fs, 0), &mut sk, &mut pk);
        let ours = SigningKey::from_seed(&s);
        assert_eq!(ours.to_bytes()[32..], sk);
        assert_eq!(ours.verifying_key().unwrap().to_bytes()[32..], pk);
    }
}

/// full byte-level vectors for the zafu call path (stronger than the single
/// coarse digest in derivation_stability.rs): prints vk digest and a
/// fixed-rng signature digest for cross-target comparison.
#[test]
fn print_cross_target_vectors() {
    use sha2::{Digest, Sha512};
    let mut h = Sha512::new();
    for i in 0u8..16 {
        let sk = SigningKey::from_seed(&[i; 32]);
        let vk = sk.verifying_key().unwrap();
        h.update(sk.to_bytes());
        h.update(vk.to_bytes());
        for m in [&b""[..], b"abc", &[i; 300]] {
            let sig = sk.sign_with_rng(&mut crng(i), m).unwrap();
            assert!(vk.verify(m, &sig).is_ok());
            h.update(sig.to_bytes());
        }
    }
    let d = h.finalize();
    eprintln!(
        "XT native digest: {}",
        d.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
}
