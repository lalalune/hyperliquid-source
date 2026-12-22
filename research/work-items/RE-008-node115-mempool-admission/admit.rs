//! Static Rust witness for node #115 mempool admission at 0x2e215f0.
//! The decoder, item weight and destruction boundaries stay external.
#![allow(dead_code)]
extern crate storage;

use std::sync::Arc;
#[repr(C)]
pub struct Action([u64; 43]);
impl Drop for Action {
    fn drop(&mut self) {
        unsafe { destroy(self) }
    }
}
#[repr(C)]
pub struct Item(u64, u64, Action, #[cfg(stride)] u64);
#[repr(C)]
pub struct Batch(Vec<Item>, u64, [u8; 20]);
#[repr(C)]
pub struct Pending {
    batch: Batch,
    bytes: Arc<Vec<u8>>,
    total: u64,
}
#[repr(u16, align(16))]
enum Error {
    Bytes([u64; 13]),
    Last = 417,
}
impl Drop for Error {
    #[inline(always)]
    fn drop(&mut self) {
        dispose(self)
    }
}
#[inline(never)]
fn dispose(e: &mut Error) {
    unsafe { release_error(e) }
}
extern "Rust" {
    fn destroy(a: &mut Action);
    fn release_error(e: &mut Error);
    fn decode(b: &[u8]) -> Result<Batch, Error>;
    fn cost(a: &Action) -> u64;
}
type Key = [u8; 32];

// Unobserved tags model the discriminant space only. Other fixes the layout.
pub enum Reason {
    Other([u64; 8]),
    K1,
    K2,
    K3,
    K4,
    K5,
    K6,
    K7,
    K8,
    K9,
    K10,
    K11,
    K12,
    K13,
    K14,
    K15,
    K16,
    K17,
    K18,
    K19,
    K20,
    K21,
    K22,
    K23,
    K24,
    K25,
    K26,
    K27,
    K28,
    K29,
    K30,
    K31,
    K32,
    K33,
    K34,
    K35,
    K36,
    #[cfg(tag)]
    K38,
    NotSigned(Key),
    #[cfg(not(tag))]
    K38,
    K39,
    K40,
    K41,
    K42,
    Large(Key, usize),
    K44,
    K45,
}
#[inline(never)]
fn admission(hash: &Key, bytes: Arc<Vec<u8>>) -> Result<Pending, Reason> {
    if bytes.len() > if cfg!(limit) { 4_999_999 } else { 5_000_000 } {
        return Err(Reason::Large(*hash, bytes.len()));
    }
    #[cfg(not(map))]
    let batch = unsafe { decode(&bytes) }.map_or_else(|_| Err(Reason::NotSigned(*hash)), Ok)?;
    #[cfg(map)]
    let batch = unsafe { decode(&bytes) }.map_err(|_| Reason::NotSigned(*hash))?;
    let mut total = 0u64;
    for item in &batch.0 {
        let w = unsafe { cost(&item.2) };
        let (s, o) = total.overflowing_add(w);
        total = if cfg!(simple) || o {
            total.saturating_add(w)
        } else {
            s
        };
    }
    Ok(Pending {
        bytes,
        batch,
        total,
    })
}

#[no_mangle]
pub fn wrap(hash: &Key, bytes: Arc<Vec<u8>>) -> Result<Pending, Reason> {
    admission(hash, bytes)
}
