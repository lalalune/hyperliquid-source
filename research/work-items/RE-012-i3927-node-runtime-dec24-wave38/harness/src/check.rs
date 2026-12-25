//! Callees that the node has elsewhere. Only their signatures matter here.
use base::*;

unsafe extern "C-unwind" {
    fn validate(out: *mut Result<Verified, Error>, signed: Signed, context: &Context);
}
unsafe extern "C" {
    fn hash(out: *mut [u8; 32], message: &Message);
}

#[inline(never)]
pub fn verify(signed: Signed, context: &Context) -> Result<Verified, Error> {
    let mut out = std::mem::MaybeUninit::uninit();
    unsafe {
        validate(out.as_mut_ptr(), signed, context);
        out.assume_init()
    }
}

#[allow(dead_code)]
pub enum Message<'a> {
    Block(&'a Block),
    Other(&'a u64),
}

#[inline(never)]
pub fn digest(message: &Message) -> [u8; 32] {
    let mut out = std::mem::MaybeUninit::uninit();
    unsafe {
        hash(out.as_mut_ptr(), message);
        out.assume_init()
    }
}
