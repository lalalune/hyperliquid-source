//! Writes a map of dated signed transactions; see `lib.rs` for the map and the time.
use rmp_dated_signed::*;
use serde::Serialize;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The signed transaction: 336 bytes aligned to 16, storage only. It is written by cloning it, converting the clone
/// to the wire record and writing that (`#[serde(into = ...)]`). Clone, conversion and the destructor of the wire
/// record are functions defined elsewhere; they are declared, not modelled.
#[derive(Serialize)]
#[serde(into = "Wire")]
#[repr(transparent)]
pub struct SignedTx(pub [u128; 21]);
/// Storage of the transaction part of the wire record: 224 bytes with a derived writer too large to be opened in
/// its caller.
#[derive(Serialize)]
pub struct WireTx {
    pub f00: u64, pub f01: u64, pub f02: u64, pub f03: u64, pub f04: u64, pub f05: u64, pub f06: u64,
    pub f07: u64, pub f08: u64, pub f09: u64, pub f10: u64, pub f11: u64, pub f12: u64, pub f13: u64,
    pub f14: u64, pub f15: u64, pub f16: u64, pub f17: u64, pub f18: u64, pub f19: u64, pub f20: u64,
    pub f21: u64, pub f22: u64, pub f23: u64, pub f24: u64, pub f25: u64, pub f26: u64, pub f27: u64,
}
/// The wire record: 304 bytes aligned to 16. For a serializer that accepts only bytes its derived writer is a
/// constant error.
#[derive(Serialize)]
pub struct Wire { pub transaction: WireTx, pub signature: [u64; 9], pad: [u128; 0] }
const _: () = {
    assert!(std::mem::size_of::<SignedTx>() == 336 && std::mem::align_of::<SignedTx>() == 16);
    assert!(std::mem::size_of::<Wire>() == 304);
    assert!(std::mem::size_of::<(Time, SignedTx)>() == 352 && std::mem::offset_of!((Time, SignedTx), 1) == 16);
};
extern "Rust" {
    fn clone_signed(input: &SignedTx) -> SignedTx;
    fn signed(input: SignedTx) -> Wire;
    fn drop_wire(input: &mut Wire);
}
impl Clone for SignedTx { #[inline(never)] fn clone(&self) -> Self { unsafe { clone_signed(self) } } }
impl Drop for Wire { #[inline(never)] fn drop(&mut self) { unsafe { drop_wire(self) } } }
impl From<SignedTx> for Wire { #[inline] fn from(x: SignedTx) -> Wire { unsafe { signed(x) } } }
/// Other users of the wire record's writer. Without them that writer has one user, the transaction's writer, is
/// opened inside it and the enlarged result stays a call in the compared closure (control `noholder`).
#[derive(Serialize)]
pub struct WireHolder { pub a: Wire, pub b: Option<Wire>, pub c: Vec<Wire> }

fn main() {
    #[cfg(not(feature = "noholder"))]
    black_box(write::<WireHolder> as fn(&WireHolder));
    // Another pair that starts with the time: keeps the tuple element writer for the time a shared function
    // (control `notuple`).
    #[cfg(not(feature = "notuple"))]
    black_box(write::<Vec<(Time, u64)>> as fn(&Vec<(Time, u64)>));
    write(&black_box(Plain::<RingMap<User, Vec<(Time, SignedTx)>>> { a: Default::default(), b: Default::default() }));
}
