//! Tree of (20-byte key, bounded channel sender and one word), built from a list. Compiled, never run.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::BTreeMap;
use std::hint::black_box as b;
type A20 = [u8; 20];
/// 16 bytes, passed by reference.
#[repr(C)]
pub struct Peer(up::Tx, [u32; 2]);
type Map = BTreeMap<A20, Peer>;
pub fn build(v: Vec<(A20, Peer)>) -> Map { v.into_iter().collect() }
/// Other users of the row drop, as in the node.
pub fn entry(m: &mut Map, k: A20, p: Peer) -> *mut Peer { m.entry(k).or_insert(p) }
pub fn retain(m: &mut Map, f: fn(&A20, &mut Peer) -> bool) { m.retain(f) }
pub fn insert(m: &mut Map, k: A20, p: Peer) -> Option<Peer> { m.insert(k, p) }
fn main() {
    b(build as fn(_) -> Map); b(entry as fn(&mut Map, A20, Peer) -> *mut Peer); b(retain as fn(&mut Map, fn(&A20, &mut Peer) -> bool)); b(insert as fn(&mut Map, A20, Peer) -> _);
    b(up::close as fn(_));
}
