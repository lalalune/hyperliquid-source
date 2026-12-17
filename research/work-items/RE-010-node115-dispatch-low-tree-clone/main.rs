use std::collections::BTreeSet;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Clone)]
pub struct NetChildVaultPositions {
    pub children: BTreeSet<[u8; 20]>,
    pub assets: BTreeSet<u32>,
}
#[inline(never)]
fn tree_clone(p: &NetChildVaultPositions) -> NetChildVaultPositions {
    p.clone()
}
fn main() {
    // Keep consuming iteration and its destructor reachable, as in the RE-002
    // collection harness. This keeps dying_next out of the map destructor.
    type Children = std::collections::btree_set::IntoIter<[u8; 20]>;
    std::hint::black_box(Children::next as fn(&mut Children) -> Option<[u8; 20]>);
    std::hint::black_box(std::mem::drop::<Children> as fn(Children));
    let input = NetChildVaultPositions {
        children: BTreeSet::new(),
        assets: BTreeSet::new(),
    };
    std::hint::black_box(tree_clone(std::hint::black_box(&input)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn layout() {
        assert_eq!(size_of::<NetChildVaultPositions>(), 48);
        assert_eq!(offset_of!(NetChildVaultPositions, children), 0);
        assert_eq!(offset_of!(NetChildVaultPositions, assets), 24);
    }

    #[test]
    fn independent_sets() {
        for children in [0u8, 1, 12, 180] {
            for assets in [0, 1, 12, 180] {
                let mut input = NetChildVaultPositions {
                    children: (0..children).map(|i| [i; 20]).collect(),
                    assets: (0..assets).map(|i| u32::MAX - i).collect(),
                };
                let copy = tree_clone(&input);
                assert_eq!(copy.children, input.children);
                assert_eq!(copy.assets, input.assets);
                input.children.clear();
                input.assets.clear();
                assert_eq!(copy.children.len(), children as usize);
                assert_eq!(copy.assets.len(), assets as usize);
            }
        }
    }
}
