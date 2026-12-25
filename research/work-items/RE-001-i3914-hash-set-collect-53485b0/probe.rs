//! Node #115 `0x53485b0`: the 32-byte keys of a vote map, collected into a `BTreeSet`.
use std::collections::BTreeSet;
use vote_map::*;

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

#[unsafe(no_mangle)]
pub fn push_set(m: &L1Map<Hash, Signature>, o: &mut Vec<BTreeSet<Hash>>) {
    push(m, o)
}
#[unsafe(no_mangle)]
pub fn count_set(m: &L1Map<Hash, Signature>) -> usize {
    count(m)
}
#[unsafe(no_mangle)]
pub fn has_key(m: &L1Map<Hash, Signature>, h: &Hash) -> bool {
    has(m, h)
}
#[unsafe(no_mangle)]
pub fn push_other_set(m: &L1Map<Hash, u64>, o: &mut Vec<BTreeSet<Hash>>) {
    push(m, o)
}

/// Collects into vectors. They share a callee with the set and decide how rustc fills its four codegen units.
macro_rules! vectors { ($($name:ident $value:ty),*) => { $(
    #[unsafe(no_mangle)]
    pub fn $name(m: &L1Map<Hash, $value>, o: &mut Vec<Vec<Hash>>) {
        o.push(m.keys().cloned().collect());
    }
)* } }
vectors!(vec_a Signature, vec_b [u64; 3], vec_c [u64; 5]);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout() {
        assert_eq!(size_of::<(Hash, Signature)>(), 0x68);
        assert_eq!(size_of::<Keys<Hash, Signature>>(), 0x48);
    }

    #[test]
    fn sorted_set_of_the_keys_for_each_length_class() {
        for n in [0u8, 1, 2, 20, 21, 200] {
            // descending, so both sorts have work to do
            let rows = (0..n).rev().map(|i| ([i; 32], Signature([0; 9])));
            for map in [L1Map::new(Rep::Small(rows.clone().collect())), L1Map::new(Rep::Large(rows.clone().collect()))] {
                let mut out = vec![];
                push_set(&map, &mut out);
                assert!(out[0].iter().copied().eq((0..n).map(|i| [i; 32])));
                assert_eq!(count_set(&map), n as usize);
                assert_eq!((has_key(&map, &[0; 32]), has_key(&map, &[n; 32])), (n > 0, false));
            }
        }
    }
}
