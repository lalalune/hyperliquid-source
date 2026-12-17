#[allow(dead_code)]
#[path = "../../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
type Hash = [u8; 32];
type Batch = [u64; 9];
#[repr(C)]
pub struct Store {
    prefix: [u64; 57],
    primary: L1Map<Hash, ([u64; 2], Batch)>,
    fallback: L1Map<Hash, Batch>,
}
pub fn lookup<'a>(store: &'a Store, hash: &Hash) -> Option<&'a Batch> {
    store
        .primary
        .get(hash)
        .map(|v| &v.1)
        .or_else(|| store.fallback.get(hash))
}
