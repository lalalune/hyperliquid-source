//! Stand-ins for the callees the compared node 115 functions reach through GOT slots: the nonce source
//! (0x15064f0, slot 0x64e0a68), the signer that takes the record by value (0x38d9c60, slot 0x64e6c60),
//! and the two foundation routines behind the log writer (0x1546700, 0x1546000).
//! Only their signatures matter to the compared bodies; names and bodies here are placeholders.
use std::hint::black_box;
use std::mem::MaybeUninit;

pub struct Out(pub [u64; 40]);

#[repr(C)] #[derive(Clone, Copy)]
pub struct Flag { pub b: u8 }

#[repr(C)] #[derive(Clone, Copy)]
pub struct Peer { pub addr: [u8; 20], pub c: u8, pub d: u8 }

/// Variant payload. Its size, 0xb7 bytes, is odd, so rustc places it after the eight-byte fields of
/// Inner although it is declared first; declared first, it is also stored first, as in node 115.
#[repr(C)]
pub union Pay { pub flag: Flag, pub peer: Peer, pub raw: MaybeUninit<[u8; 0xb7]> }

/// Layout stand-in for the variant part: tag at +0x10 of the record, payload at +0x48.
pub struct Inner { pub pay: Pay, pub tag: u64, pub one: u64, pub z: [u64; 3], pub x: u64, pub nonce2: u64 }

/// Layout stand-in for the 0x120-byte record passed to the signer.
#[repr(C)]
pub struct Act { pub a: u64, pub nonce: u64, pub inner: Inner, pub y: u64, pub t: Option<[u8; 0x14]>, pub b2: u8 }

#[inline(never)]
pub fn next_nonce() -> u64 { black_box(7) }

#[inline(never)]
pub fn sign(a: Act) -> Out { let mut o = Out([0; 40]); o.0[0] = black_box(&a).inner.x; o }

/// Stand-in for the value 0x1546700 returns (0xb0 bytes in node 115's frame) and 0x1546000 consumes.
pub struct Spec(pub [u64; 22]);
pub struct Wr(pub [u64; 30]);

#[inline(never)]
pub fn open(path: &str) -> Spec { let mut o = Spec([0; 22]); o.0[0] = black_box(path.len() as u64); o }

#[inline(never)]
pub fn wrap(s: Spec) -> Wr { let mut o = Wr([0; 30]); o.0[0] = black_box(&s).0[3]; o }
