//! 0x23fd480: cancels every order in one status. MIT.
mod cancel;
mod rmap;

#[inline(never)]
pub fn keep() -> usize { cancel::sweep as usize ^ cancel::user_gone as usize }
