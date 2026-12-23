// MIT. Stand-in types for #115 0x24ac510 (issue 11390, rust-core-p03): drop_in_place of a record
// { u64, L1Map<24-byte key, Tx>, BTreeSet<[u8; 20]> } where Tx is 16 bytes, an Arc at +0 plus a word, with its own
// Drop impl (0x2cdacc0 in #115). Types are layout equivalents. rows_set is a build device (second B-tree user);
// codegen-units = 4 (Cargo.toml) is also a build device.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::sync::Arc;
#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub struct Tx { pub a: Arc<[u64; 4]>, pub id: u64 }
impl Drop for Tx {
    #[inline(never)]
    fn drop(&mut self) { (black_box(sink as fn(*mut u8)))(self as *mut Self as *mut u8); }
}
#[repr(C)]
pub struct S { pub n: u64, pub m: L1Map<[u64; 3], Tx>, pub set: BTreeSet<[u8; 20]> }
#[inline(never)]
pub fn sink(p: *mut u8) { black_box(p); }
#[inline(never)]
pub fn keep<X: ?Sized>(f: unsafe fn(*mut X)) { black_box(f); }
#[inline(never)]
fn rows_tx(m: BTreeMap<[u64; 3], Tx>) -> Vec<([u64; 3], Tx)> { m.into_iter().collect() }
#[inline(never)]
fn rows_set(m: BTreeSet<[u8; 20]>) -> Vec<[u8; 20]> { m.into_iter().collect() }
fn main() {
    println!("{}", rows_set(black_box(BTreeSet::new())).len());
    keep(std::ptr::drop_in_place::<S>);
    keep(std::ptr::drop_in_place::<BTreeMap<[u64; 3], Tx>>);
}
