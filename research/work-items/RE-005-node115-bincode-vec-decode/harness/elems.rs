//! Upstream crate of the identity harness.
//!
//! `RawVec::<T>::grow_one` is `#[inline(never)]`, so rustc 1.95.0 shares one
//! instance per element type across crates. In #115 every `Vec<T>` decoder
//! reaches it through a GOT slot, which means the instance lives in another
//! crate. These functions create that instance outside the harness binary.
//! The element types are layout stand-ins: the decoder body depends on the
//! size, alignment, niche and drop glue of `T`, not on its name.
#![forbid(unsafe_code)]

pub type Bytes32 = [u8; 32];
pub type Words3 = [u64; 3];
pub type Words4 = [u64; 4];
pub type Words9 = [u64; 9];
pub type Words12 = [u64; 12];
pub type Words13 = [u64; 13];

pub fn push_bytes32(v: &mut Vec<Bytes32>, x: Bytes32) { v.push(x) }
pub fn push_words3(v: &mut Vec<Words3>, x: Words3) { v.push(x) }
pub fn push_words4(v: &mut Vec<Words4>, x: Words4) { v.push(x) }
pub fn push_words9(v: &mut Vec<Words9>, x: Words9) { v.push(x) }
pub fn push_words12(v: &mut Vec<Words12>, x: Words12) { v.push(x) }
pub fn push_words13(v: &mut Vec<Words13>, x: Words13) { v.push(x) }
