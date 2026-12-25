//! Layout and drop of the signing key. Names follow the public `ecdsa`, `elliptic-curve` and `zeroize` crates.
use std::hint::black_box;
use std::marker::PhantomData;
use std::sync::atomic::{Ordering, compiler_fence};

#[derive(Clone, Copy)]
pub struct AffinePoint {
    pub x: [u64; 5],
    pub y: [u64; 5],
    pub infinity: u8,
}

pub struct VerifyingKey {
    pub inner: AffinePoint,
}

pub trait Zeroize {
    fn zeroize(&mut self);
}
pub trait DefaultIsZeroes: Copy + Default {}
impl<Z: DefaultIsZeroes> Zeroize for Z {
    fn zeroize(&mut self) {
        // SAFETY: `self` is a valid, aligned and exclusive reference to a `Copy` value.
        unsafe { std::ptr::write_volatile(self, Z::default()) };
        compiler_fence(Ordering::SeqCst);
    }
}

#[derive(Clone, Copy, Default)]
pub struct Scalar(pub [u64; 4]);
impl Scalar {
    pub const ONE: Scalar = Scalar([1, 0, 0, 0]);
}
impl DefaultIsZeroes for Scalar {}

pub struct NonZeroScalar {
    pub scalar: Scalar,
}
impl Zeroize for NonZeroScalar {
    /// Zeros, then one: the type may never hold zero.
    fn zeroize(&mut self) {
        self.scalar.zeroize();
        self.scalar = Scalar::ONE;
    }
}

pub struct Secp256k1;
/// Generic over the curve, so its drop code is one shared instance.
pub struct SigningKeyOf<C> {
    pub secret: NonZeroScalar,
    pub verifying_key: VerifyingKey,
    pub curve: PhantomData<C>,
}
pub type SigningKey = SigningKeyOf<Secp256k1>;

impl<C> SigningKeyOf<C> {
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }
}
impl<C> Drop for SigningKeyOf<C> {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

#[derive(Debug)]
pub struct Error {
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

/// Stand-in for the key parser: only its result type and its ability to panic matter.
#[inline]
pub fn signing_key_from_bytes(bytes: &[u8; 32]) -> Result<SigningKey, Error> {
    let words: [u64; 4] = std::array::from_fn(|i| black_box(bytes[i]) as u64);
    assert!(words[3] != 7);
    if words[0] == 0 {
        return Err(Error { source: black_box(None) });
    }
    let inner = black_box(AffinePoint { x: [words[0]; 5], y: [words[1]; 5], infinity: 0 });
    Ok(SigningKeyOf {
        secret: NonZeroScalar { scalar: Scalar(words) },
        verifying_key: VerifyingKey { inner },
        curve: PhantomData,
    })
}
