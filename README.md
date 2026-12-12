# falconed

a hybrid signature scheme combining ed25519 and falcon-512, and a hybrid
KEM combining x25519 and ML-KEM-768.

the design goal is simple: if either the classical or post-quantum
component is broken, the hybrid construction remains at least as strong
as the surviving component. this is the standard "concatenation combiner"
approach — the hybrid is no weaker than its strongest constituent.

## design

### signatures

a `SigningKey` holds an ed25519 signing key and a falcon-512 signing key,
both derived deterministically from a 32-byte seed via domain-separated
SHA-512:

```text
ed25519_seed  = SHA-512(len("falconed-ed25519")  || "falconed-ed25519"  || seed)[..32]
falcon_stream = SHA-512(len("falconed-falcon")   || "falconed-falcon"   || seed)
x25519_seed   = SHA-512(len("falconed-x25519")   || "falconed-x25519"   || seed)[..32]
mlkem_seed    = SHA-512(len("falconed-mlkem")    || "falconed-mlkem"    || seed)
```

the ML-KEM branch consumes the full 64-byte digest as the FIPS 203 `(d || z)`
seed pair. the falcon branch expands its digest with `SHA-512(key || counter)`
and feeds that to fn-dsa's keygen directly. neither routes through a
third-party CSPRNG, so an identity depends only on the seed — not on some
dependency's output stream.

signing produces the concatenation `ed25519_sig || falcon_sig`. both
components sign the same bound message, `len(ctx) || ctx || vk || msg`: the
caller's context (`sign_with_context`, at most 255 bytes; empty for `sign`),
the WHOLE 929-byte hybrid verifying key, then the message. binding the full
key means a key built from one party's ed25519 half and another's falcon half
accepts no mix of their signature halves; the context keeps one protocol's
signatures from verifying in another (`falconed-substrate` signs under its
own). verification checks both components
unconditionally — `verify()` does not short-circuit on the first failure,
preventing timing side-channels that would reveal which component failed.
a `verify_fast()` method is provided for contexts where all inputs are
public and timing is irrelevant.

ed25519 verification is strict (`verify_strict`), and `VerifyingKey::from_bytes`
rejects small-order ed25519 public keys. a small-order key would make the
ed25519 half vacuous while still appearing to satisfy "an attacker must break
both".

### encryption

the hybrid KEM combines x25519 ECDH with ML-KEM-768. the KEM combiner
follows the [X-Wing][xwing] design philosophy, placing the ML-KEM shared
secret first in the KDF input for alignment with FIPS SP 800-56Cr2.
the combiner binds the full transcript: both public keys and both
ciphertexts are included in the KDF input. decapsulation runs both
KEMs unconditionally before checking for errors.

authenticated encryption uses ChaCha20-Poly1305 with a key commitment
scheme to prevent invisible salamanders (key-commitment attacks on AEAD).

`seal`/`open` take an `aad` argument: authenticated but not encrypted, and
bound into the key commitment as well as the AEAD. use it to tie a ciphertext
to its context so it cannot be replayed into another one. pass `b""` if there
is nothing to bind.

**this is not sender-authenticated.** the KEM is ephemeral-static (HPKE Base
mode): anyone holding the recipient's `EncryptionPublicKey` can produce a
ciphertext that opens correctly. a successful `open` proves only that *someone*
encrypted to you. sign the plaintext if you need to know who.

### key hierarchy

`SpendingKey` is the master secret (a 32-byte seed). it derives:
- a `SigningKey` (ed25519 + falcon-512) for signatures
- a `ViewingKey` (x25519 + ML-KEM-768) for encryption

all derivation is deterministic and domain-separated. if you don't need
the master seed after derivation, `into_keys()` zeroizes it immediately.

[xwing]: https://eprint.iacr.org/2024/039

## usage

```rust
use falconed::{os_rng, SigningKey, VerifyingKey, Signature};

let sk = SigningKey::generate(&mut os_rng());
let vk = sk.verifying_key().unwrap();

let msg = b"the quick brown fox";
let sig = sk.sign(msg).unwrap();

assert!(vk.verify(msg, &sig).is_ok());
```

implements `signature::Signer` and `signature::Verifier` for
interoperability with the `signature` crate ecosystem.

## wire format

fixed-size concatenation. no length prefixes, no ASN.1, no negotiation.

```text
SigningKey    = ed25519_seed (32) || falcon_sk  (1345) = 1377 bytes
VerifyingKey  = ed25519_vk   (32) || falcon_vk   (897) =  929 bytes
Signature     = ed25519_sig  (64) || falcon_sig  (666) =  730 bytes
ViewingKey    = x25519_sk    (32) || mlkem_seed   (64) =   96 bytes
EncryptionPublicKey = x25519_pk (32) || mlkem_ek (1184) = 1216 bytes
```

the `ViewingKey`'s ML-KEM half is its 64-byte `(d || z)` seed, not an expanded
decapsulation key — that is the format FIPS 203 prefers and the only one that
round-trips exactly.

`to_bytes()` / `from_bytes()` on all types. `TryFrom<&[u8]>` works as
expected.

## features

| feature | default | description |
|---------|---------|-------------|
| `std` | yes | `std::error::Error` impl |
| `zeroize` | yes | kept for compatibility: zeroization is always on now |
| `serde` | no | serde `Serialize`/`Deserialize` |
| `hazmat` | no | expose internal key components |

there is deliberately **no** `simd` feature; see "derivation stability" below.
substrate `sp_core::Pair` integration lives in the separate `falconed-substrate`
crate, so this one does not inherit polkadot-sdk's release cadence.

### `no_std`

disable default features. requires `alloc` — falcon's internals and
domain-tagged message construction need a global allocator.

```toml
falconed = { version = "0.1", default-features = false }
```

## security

**combiner model.** the signature combiner is concatenation: sign with
both, verify both. an attacker must break *both* ed25519 and falcon-512
to forge. the two components are not cryptographically bound to each
other beyond sharing the same message; security relies on both
components being checked. this is a standard construction but has not
been formally analyzed for this specific instantiation.

**timing.** `verify()` evaluates both components unconditionally to avoid
leaking which failed. `verify_fast()` short-circuits and must only be
used when timing is irrelevant (all inputs public). decapsulation runs
both KEMs before returning. key commitment uses `subtle::ConstantTimeEq`.
constant-time properties of the underlying primitives depend on
`ed25519-dalek` and `fn-dsa`. falcon's Gaussian sampler in particular is an
active side-channel research area; this crate inherits fn-dsa's choices and
makes no independent claim, which is worth weighing if you sign on shared
hardware.

**zeroization.** always on, whatever the features (it used to need the
`zeroize` feature, which a `--no-default-features` build such as wasm32
dropped silently). the falcon secret key and the master seed are zeroized on
drop; `ed25519-dalek`, `x25519-dalek`, `ml-kem` and `chacha20poly1305` are
built with their own zeroization; `SigningKey::zeroize()` clears both secrets;
KEM intermediates are wiped after use. decoded falcon signing
keys are zeroized after each signing operation, and `SpendingKey::into_keys()`
zeroizes the seed immediately.

anything a `to_bytes()` hands back is a plain array **you** own — it is not
zeroized for you. same for `Pair::to_raw_vec()`, which returns the master seed.
and we cannot stop the optimizer, OS, or hardware from having copied a secret
elsewhere; this is defense in depth, not a guarantee.

**derivation stability.** an identity is a pure function of its 32-byte master
seed. if that mapping ever changes, every existing key is orphaned — a wallet
re-derives a different account and silently cannot see its own funds.

this is not hypothetical. fn-dsa 0.3 had a `shake256x4` feature that changed the
seed → key expansion *inside* `keygen_from_seed`, and this crate once exposed it
as `simd`. because cargo unifies features across the whole dependency graph, any
unrelated crate anywhere downstream enabling it would have rekeyed every
identity in that build — no API change, no warning. exact version pins did not
help: the pin was already exact and the code path changed *within* the pinned
version.

what protects it now:

- fn-dsa 0.4 removed the feature upstream, and ML-KEM derivation moved to the
  spec-defined `(d || z)` seed, so neither branch depends on RNG consumption.
- the four derivation-critical crates are `=`-pinned.
- `tests/derivation_stability.rs` pins a digest over *all* derived material, and
  CI runs it across the entire feature matrix — so a feature that reaches a
  derivation path fails the build rather than shipping.

**do not re-pin those vectors to make a build pass.** a change there is a
major-version, migration-plan sized decision.

**not audited.** this crate has not received a professional security
audit. use it at your own risk.

## benchmarks

AMD Ryzen 9 7950X, single-threaded:

| operation | time |
|-----------|------|
| keygen | ~2.0 ms |
| sign | ~162 µs |
| verify | ~34 µs |

## implementation

the falcon backend is [fn-dsa](https://crates.io/crates/fn-dsa) by
thomas pornin (the original falcon author). pure rust, no C bindings.

MSRV: **1.85**.

## license

MIT or Apache-2.0.
