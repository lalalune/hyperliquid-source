use std::borrow::Borrow;
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct AffinePoint {
    pub x: [u64; 5],
    pub y: [u64; 5],
    pub infinity: u8,
}

pub struct VerifyingKey {
    pub inner: AffinePoint,
}

pub struct SigningKey {
    pub secret: [u64; 4],
    pub verifying_key: VerifyingKey,
}

impl SigningKey {
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        unsafe { std::ptr::write_volatile(&mut self.secret, [0u64; 4]) };
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

#[derive(Debug)]
pub struct Error {
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

#[inline]
pub fn signing_key_from_bytes<B: std::borrow::Borrow<[u8; 32]>>(bytes: B) -> Result<SigningKey, Error> {
    let w: [u64; 4] = unsafe { std::mem::transmute(*bytes.borrow()) };
    if black_box(w[0]) == 0 {
        return Err(Error { source: black_box(None) });
    }
    let p = black_box(AffinePoint { x: [w[0]; 5], y: [w[1]; 5], infinity: 0 });
    Ok(SigningKey { secret: w, verifying_key: VerifyingKey { inner: p } })
}

