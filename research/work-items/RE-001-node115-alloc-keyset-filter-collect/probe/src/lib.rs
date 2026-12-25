use node115_base::l1_map::L1Map;
use std::collections::BTreeSet;
use std::hint::black_box;

/// Key sets of an L1Map with 16-byte rows, filtered by a captured mode byte (RE-010 keyset probe closure).
pub mod coll {
    use super::*;
    #[inline(never)]
    pub fn keys_a<'a>(m: &'a L1Map<u64, u64>, mode: &u8) -> BTreeSet<&'a u64> {
        m.iter().map(|(k, _)| k).filter(|k| *mode != 2 || (**k != 125 && **k != 135)).collect()
    }
    #[inline(never)]
    pub fn keys_b<'a>(m: &'a L1Map<u64, u64>, mode: &u8) -> BTreeSet<&'a u64> {
        m.iter().map(|(k, _)| k).filter(|k| *mode != 2 || (**k != 125 && **k != 135)).collect()
    }
}

pub fn run() {
    let n: L1Map<u64, u64> = black_box(L1Map::default());
    let mode = black_box(2u8);
    black_box(coll::keys_a(&n, &mode));
    black_box(coll::keys_b(&n, &mode));
}
