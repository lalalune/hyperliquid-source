//! Stand-ins for definitions the #115 dex_registry code imports from another crate (MIT).
//! Only their signatures and attributes matter; both functions are reached through the GOT in the target.
#![forbid(unsafe_code)]
use chrono::NaiveDateTime;

/// Membership set at state +0x3f08 / +0x4a78. The Cell gives it interior mutability, so the state pointer
/// escapes through the call (cfg neg_plain_set drops it: the time copy then sinks below the lookup).
pub struct Set {
    pub v: Vec<[u8; 20]>,
    #[cfg(not(neg_plain_set))]
    pub hits: std::cell::Cell<u64>,
}
#[inline(never)]
pub fn contains(s: &Set, a: &[u8; 20]) -> bool {
    std::hint::black_box(s.v.contains(a))
}

pub struct Engine { pub x: Vec<u64> }
/// 0x70-byte error enum: 0x10a = missing optional value (built eagerly and dropped), 0x156 = unknown perp dex index.
/// The unused variants only give it out-of-line drop glue and the Ok niche 0x1a2.
#[repr(u16)]
#[derive(Debug)]
pub enum L1Error {
    First = 0,
    Pad([u128; 6]) = 4,
    Small(u16, u32) = 1,
    S1(String) = 2,
    S2(String, String) = 3,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    S3(String) = 0x100,
    Missing = 0x10a,
    UnknownPdi = 0x156,
    Last = 0x1a1,
}

/// 32-byte moved argument with an owned String at +0 (freed with sdallocx on unwind).
pub struct Sx { pub name: String, pub a: u8, pub b: u8 }
/// Clearinghouse (0x510 B); only its address is used here.
pub struct Ch { _p: [u8; 0x510] }
/// 0x71-byte request: rustc places s@0, ch@0x20, v@0x28, r9@0x38, a7@0x40, r8@0x48, now@0x50, who@0x5c (tag) / 0x5d.
pub struct Req<'a> {
    pub now: NaiveDateTime,
    pub who: Option<[u8; 20]>,
    pub v: (u64, u64),
    pub s: Sx,
    pub ch: &'a Ch,
    pub o: Option<u64>,
    pub r8: u64,
}
#[inline(never)]
pub fn submit(e: &Engine, r: Req<'_>) -> Result<u64, L1Error> {
    std::hint::black_box((e as *const Engine, &r));
    drop(r);
    if std::hint::black_box(r9tag()) { Ok(1) } else { Err(L1Error::Missing) }
}

#[inline(never)]
pub fn r9tag() -> bool { std::hint::black_box(true) }

/// A default (all-zero) user address.
pub fn zero_addr() -> [u8; 20] { let mut a = [1u8; 20]; a.fill(0); a }

/// A user address.
pub struct User(pub [u8; 20]);
impl User {
    pub fn zero() -> User { let mut a = [1u8; 20]; a.fill(0); User(a) }
}

/// System address of a token: prefix byte 0x32, zeros, index big-endian in the last 8 bytes.
pub fn sys_addr(be: [u8; 8]) -> [u8; 20] {
    let mut a = [0u8; 20];
    a[0] = 0x32;
    a[12..].copy_from_slice(&be);
    a
}
