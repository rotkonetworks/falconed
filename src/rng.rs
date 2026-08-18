//! rng plumbing.
//!
//! this crate's public API speaks `rand_core` 0.10 (`CryptoRng`), which is what
//! ed25519-dalek 3, x25519-dalek 3 and ml-kem 0.3 use. fn-dsa 0.4 is still on
//! the `rand_core` 0.6 trait ecosystem, so falcon signing needs a bridge.
//!
//! the bridge is a pure trait-level shim: every call forwards to the caller's
//! rng unchanged. no buffering, no reseeding, no additional entropy source.

/// adapter exposing a `rand_core` 0.10 rng through the `rand_core` 0.6 traits
/// that fn-dsa requires.
///
/// only constructed around an rng the caller already vouched for as
/// cryptographically secure, so the `CryptoRng` marker carries across.
pub(crate) struct FnDsaRng<'a, R: rand_core::CryptoRng + ?Sized>(pub(crate) &'a mut R);

impl<R: rand_core::CryptoRng + ?Sized> rand_core_06::RngCore for FnDsaRng<'_, R> {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core_06::Error> {
        self.0.fill_bytes(dest);
        Ok(())
    }
}

// safety of this marker rests on the `rand_core::CryptoRng` bound on `R`.
impl<R: rand_core::CryptoRng + ?Sized> rand_core_06::CryptoRng for FnDsaRng<'_, R> {}

/// a deterministic byte stream expanded from a 64-byte KDF output.
///
/// `block_i = SHA-512(key || i)`, concatenated. this exists so falcon key
/// generation can be driven straight from `domain_kdf(...)` output instead of
/// through a general-purpose CSPRNG.
///
/// two reasons, in order of importance:
///
/// 1. **auditability.** fn-dsa's keygen draws a fixed-size seed from the rng
///    and derives everything from it deterministically. routing that through a
///    third-party CSPRNG made the identity depend on that crate's output
///    stream — the same class of coupling that made the old `simd` feature
///    able to silently rekey everyone. the stream is now defined here, in
///    terms of a hash we already use.
/// 2. it drops `rand_chacha` (and with it `ppv-lite86` and `zerocopy`) from
///    the dependency graph.
///
/// the stream is unbounded, so there is no exhaustion case to get wrong if a
/// future fn-dsa draws more bytes — though that would still change derived
/// keys, which is what the pinned vectors are there to catch.
///
/// this is expansion of existing secret material, not an entropy source. it
/// must only ever be constructed from a KDF output.
pub(crate) struct SeedStream {
    key: [u8; 64],
    block: [u8; 64],
    counter: u64,
    pos: usize,
}

impl SeedStream {
    pub(crate) fn new(key: [u8; 64]) -> Self {
        let mut this = Self { key, block: [0u8; 64], counter: 0, pos: 64 };
        this.refill();
        this
    }

    fn refill(&mut self) {
        use sha2::{Digest, Sha512};
        let digest = Sha512::new()
            .chain_update(self.key)
            .chain_update(self.counter.to_le_bytes())
            .finalize();
        self.block.copy_from_slice(&digest);
        self.counter = self.counter.wrapping_add(1);
        self.pos = 0;
    }
}

impl Drop for SeedStream {
    fn drop(&mut self) {
        crate::zeroize_bytes(&mut self.key);
        crate::zeroize_bytes(&mut self.block);
    }
}

impl rand_core_06::RngCore for SeedStream {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut written = 0;
        while written < dest.len() {
            if self.pos == self.block.len() {
                self.refill();
            }
            let take = core::cmp::min(dest.len() - written, self.block.len() - self.pos);
            dest[written..written + take].copy_from_slice(&self.block[self.pos..self.pos + take]);
            self.pos += take;
            written += take;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core_06::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

// the stream is only ever seeded from a domain-separated KDF over the master
// secret, so it is as unpredictable as that secret.
impl rand_core_06::CryptoRng for SeedStream {}

/// the operating system rng, as an infallible `rand_core` 0.10 `CryptoRng`.
///
/// requires the `std` feature: bare-metal targets have no OS entropy source, so
/// there is nothing honest to return. use
/// [`sign_with_rng`](crate::SigningKey::sign_with_rng) with your own rng there.
///
/// used as the default source for [`SigningKey::sign`](crate::SigningKey::sign)
/// and anywhere else the caller did not supply an rng.
///
/// # panics
///
/// panics if the operating system entropy source fails. that is the same
/// posture `rand`'s `OsRng` takes: a machine that cannot produce randomness
/// must not be allowed to produce a signature.
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub fn os_rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}
