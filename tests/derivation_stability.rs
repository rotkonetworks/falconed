//! derivation stability: seed → identity must depend on the seed and nothing else.
//!
//! ## why this file exists
//!
//! falconed derives a whole identity from one 32-byte master seed. if that
//! mapping ever changes, every existing key is orphaned: a wallet re-derives a
//! different account and cannot see or spend what the old one held. there is no
//! recovery and no error message — it just silently becomes a different person.
//!
//! this happened once already. fn-dsa 0.3 had a `shake256x4` feature that
//! changed the seed → key expansion *inside* `keygen_from_seed`, and falconed
//! exposed it as a `simd` feature. because cargo unifies features across the
//! whole dependency graph, any unrelated crate anywhere downstream enabling it
//! would have rekeyed every identity in that build, with no API change and no
//! warning. version pins do not help: the pin was already exact, and the code
//! path changed *within* the pinned version.
//!
//! fn-dsa 0.4 removed that feature and ml-kem 0.3 replaced rng-driven keygen
//! with a spec-defined `(d || z)` seed, so both derivation branches are now
//! stable by construction rather than by luck. this file is the tripwire that
//! keeps it that way.
//!
//! ## what protects the mapping now
//!
//! 1. the pinned vector below, which covers *all* derived material at once.
//! 2. `=`-pinned versions on the four derivation-critical crates.
//! 3. no cargo feature on this crate reaches a derivation code path — CI runs
//!    this test across the whole feature matrix to keep that true.
//!
//! if this test fails, do not update the constant to make it pass unless you
//! intend to orphan every existing key. that is a major-version, migration-plan
//! sized decision.

use falconed::{SpendingKey, SEED_SIZE, VERIFYING_KEY_SIZE, VIEWING_KEY_SIZE};
use sha2::{Digest, Sha512};

/// the one seed everything below is derived from.
const TEST_SEED: [u8; SEED_SIZE] = [0xAB; SEED_SIZE];

/// SHA-512 over every byte of derived key material, public and private.
///
/// a change anywhere — ed25519, falcon, x25519, or ml-kem — moves this digest.
const PINNED_IDENTITY_DIGEST: [u8; 64] = [
    0xc0, 0xa0, 0xe6, 0xc4, 0x34, 0x5a, 0xf2, 0x24, 0xdd, 0xa2, 0x9f, 0xe1, 0x7a, 0x0a, 0x9e, 0x0a,
    0x36, 0x46, 0x18, 0x19, 0x73, 0x75, 0x71, 0x7f, 0x67, 0xb6, 0x41, 0x9a, 0xd3, 0x90, 0xe0, 0x55,
    0x9d, 0x32, 0xcd, 0xbe, 0x77, 0x20, 0x83, 0x1a, 0xb9, 0x11, 0x85, 0x03, 0x74, 0x48, 0xa1, 0xd1,
    0x40, 0xdf, 0x3d, 0x48, 0x2b, 0x0a, 0x86, 0x5a, 0x44, 0x48, 0x02, 0xb2, 0x01, 0xb2, 0x87, 0xdf,
];

/// hash every piece of derived material for one seed.
fn identity_digest(seed: &[u8; SEED_SIZE]) -> [u8; 64] {
    let sk = SpendingKey::from_seed(seed);
    let signing = sk.signing_key().to_bytes();
    let viewing = sk.viewing_key().to_bytes();
    let verifying = sk.verifying_key().unwrap().to_bytes();
    let encryption = sk.encryption_public_key().to_bytes();

    let digest = Sha512::new()
        .chain_update(signing)
        .chain_update(viewing)
        .chain_update(verifying)
        .chain_update(encryption)
        .finalize();

    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

/// the whole identity, pinned in one shot.
///
/// this is deliberately coarse: it does not tell you *which* branch changed,
/// only that something did. the per-component vectors in the library tests
/// narrow it down once this fires.
#[test]
fn full_identity_derivation_is_pinned() {
    assert_eq!(
        identity_digest(&TEST_SEED),
        PINNED_IDENTITY_DIGEST,
        "BREAKING: seed -> identity derivation changed. every existing key is \
         now orphaned. do not re-pin this constant unless that is intended and \
         planned for."
    );
}

/// derivation must be a pure function of the seed — no ambient rng, no clock,
/// no global state leaking into the mapping.
#[test]
fn derivation_is_deterministic_across_repeated_calls() {
    let first = identity_digest(&TEST_SEED);
    for _ in 0..8 {
        assert_eq!(identity_digest(&TEST_SEED), first);
    }
}

/// a one-bit change in the seed must change the identity.
#[test]
fn adjacent_seeds_derive_distinct_identities() {
    let mut neighbour = TEST_SEED;
    neighbour[0] ^= 1;
    assert_ne!(identity_digest(&TEST_SEED), identity_digest(&neighbour));
}

/// the serialized sizes are part of the wire format; a silent change to any of
/// them would break stored keys just as surely as a derivation change.
#[test]
fn serialized_sizes_are_pinned() {
    assert_eq!(VERIFYING_KEY_SIZE, 929, "verifying key size changed");
    // x25519 secret (32) + ml-kem (d || z) seed (64)
    assert_eq!(VIEWING_KEY_SIZE, 96, "viewing key size changed");
}
