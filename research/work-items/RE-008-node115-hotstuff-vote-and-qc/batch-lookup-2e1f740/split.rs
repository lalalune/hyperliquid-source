#[allow(dead_code)]
#[path = "../../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
type Hash = [u8; 32];
type Batch = [u64; 9];
#[repr(C)]
struct Primary([u64; 2], Batch);
#[repr(C)]
pub struct Store {
    prefix: [u64; 57],
    primary: L1Map<Hash, Primary>,
    fallback: L1Map<Hash, Batch>,
}
use std::collections::VecDeque;
#[inline(never)]
fn search<T>(rows: &VecDeque<(Hash, T)>, hash: &Hash) -> Result<usize, usize> {
    rows.binary_search_by(|r| r.0.cmp(hash))
}
#[inline(always)]
fn find<'a, T>(map: &'a L1Map<Hash, T>, hash: &Hash) -> Option<&'a T> {
    match map {
        L1Map::Small(rows) => rows.get(search(rows, hash).ok()?).map(|r| &r.1),
        L1Map::Large(tree) => tree.get(hash),
    }
}
pub fn lookup<'a>(store: &'a Store, hash: &Hash) -> Option<&'a Batch> {
    find(&store.primary, hash)
        .map(|v| &v.1)
        .or_else(|| find(&store.fallback, hash))
}
