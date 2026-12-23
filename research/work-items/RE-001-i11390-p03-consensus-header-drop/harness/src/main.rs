// MIT. Drop glue of the consensus block Header (issue 11390, rust-core-p03), #115 window 0x2313280.
// Layout from RE-001-node115-foundation-header-index (376-byte Header, Parent at +0x18); L1Map is the
// Small(VecDeque)/Large(BTreeMap) stand-in of the p03 record-drop packets. Row and field types are layout
// equivalents. rows_sig is a build device: a second B-tree user that keeps IntoIter::dying_next out of line.
// codegen-units = 2 (Cargo.toml) is also a build device; see ../README.md.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub type Address = [u8; 20];
pub type Digest = [u8; 32];
pub struct Signature { pub r: [u64; 4], pub s: [u64; 4], pub v: u8 }
pub struct TimeoutSignature { pub round: u64, pub signature: Signature }
#[repr(C)]
pub struct Qc { pub signatures: L1Map<Address, Signature>, pub rounds: [u64; 5], pub block: Digest }
#[repr(C)]
pub struct Tc { pub high_qc: Qc, pub signatures: L1Map<Address, TimeoutSignature>, pub round: u64 }
pub enum Parent { Qc(Qc), Tc { tc: Tc, extra: Option<Qc> } }
#[repr(C)]
pub struct Header { pub transactions: Vec<Digest>, pub parent: Parent, pub fixed: [u64; 13] }
const _: () = assert!(size_of::<Header>() == 376 && std::mem::offset_of!(Header, parent) == 24);
#[inline(never)]
fn pin<T>() -> usize { black_box(std::ptr::drop_in_place::<T> as *const () as usize) }
#[inline(never)]
fn rows_sig(m: BTreeMap<Address, Signature>) -> Vec<(Address, Signature)> { m.into_iter().collect() }
fn main() {
    println!("{}", rows_sig(black_box(BTreeMap::new())).len());
    println!("{} {} {} {}", pin::<Header>(), pin::<Tc>(), pin::<Option<Qc>>(), pin::<Qc>());
}
