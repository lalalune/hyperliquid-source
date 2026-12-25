#![allow(dead_code)]
#[path = "../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;

type Key = [u8; 20];
type Payload = [u32; 3];
// The observed outer lookup does not compare a key. Use a single-key
// domain and retain the uninspected second half of the 64-byte row.
type Table = L1Map<(), (L1Map<Key, Payload>, [u64; 4])>;

#[inline(never)]
#[unsafe(no_mangle)]
pub fn project<'a>(
    capture: &&&Key,
    owner: &Key,
    table: &'a Table,
) -> Option<(Key, &'a Payload)> {
    let selector = **capture;
    let payload = table.get(&())?.0.get(selector)?;
    Some((*owner, payload))
}

fn main() {
    std::hint::black_box(project as *const ());
}
