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
