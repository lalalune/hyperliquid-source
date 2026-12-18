//! RE-004, node #115. Follow a batch through both polls and the ID index.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
include!("source.rs");

// Rust does not guarantee this layout across targets or compilers.
// Fail constant evaluation if the first four bytes include padding or
// do not select the expected variant for this concrete pair of integers.
const fn tag(row: &Option<Item>) -> u32 {
    // SAFETY: pinned x86-64 rustc layout below, aligned u64 discriminant.
    unsafe { (row as *const Option<Item>).cast::<u32>().read() }
}
const _: () = {
    assert!(std::mem::size_of::<Option<Item>>() == 24);
    assert!(tag(&None) == 0);
    assert!(tag(&Some((0, 0))) == 1);
    assert!(tag(&Some((usize::MAX, u64::MAX))) == 1);
};

struct Orders<I>(I);
impl<I: Iterator<Item = Item>> Iterator for Orders<I> {
    type Item = Item;
    #[inline(always)]
    fn next(&mut self) -> Option<Item> {
        let r = rollover(&mut self.0);
        if tag(&r) == 1 {
            // SAFETY: only Some has low discriminant word one on this target.
            Some(unsafe { r.unwrap_unchecked() })
        } else {
            None
        }
    }
}
fn take<I: Iterator<Item = Item>>(it: I) -> Vec<Item> {
    Orders(it).collect()
}
mod collector {
    use super::*;
    pub fn batch<'a>(
        rows: Vec<Descriptor<'a>>,
        meta: &'a Vec<[u64; 4]>,
        owner: &'a Address,
        context: &'a u64,
    ) -> Vec<Item> {
        take(stream(rows, meta, owner, context))
    }
}
use collector::batch;
fn main() {
    black_box(secondary as *const ());
    black_box(root as *const ());
    black_box(batch as *const ());
    black_box(Vec::<[usize; 4]>::reserve as fn(&mut Vec<[usize; 4]>, usize));
}
// A second consumer keeps the map search shared in this probe.
fn secondary(map: &IndexMap<u64, usize, BuildHasherDefault<IdHash>>, k: u64) -> bool {
    map.contains_key(&k)
}
#[test]
fn batch_matches_and_growth() {
    let mut b = tests::book(&[
        71,
        2,
        9,
        3,
        4,
        5,
        6,
        7,
        8,
        10,
        11,
        12,
        13,
        14,
        15,
        16,
        17,
        0,
        u64::MAX,
    ]);
    b.slab[7].side = true;
    b.slab[1].state = 2;
    b.slab[2].owner[19] ^= 1;
    b.orders.entries.insert(3, usize::MAX);
    b.orders.entries.shift_remove(&5);
    let owner = [11; 20];
    let meta = vec![[0, 1, 0, 0], [1, 0, 0, 0]];
    assert!(batch(vec![], &meta, &owner, &1).is_empty());
    assert!(batch(vec![(0, &b)], &meta, &[0; 20], &1).is_empty());
    let got = batch(vec![(1, &b), (0, &b), (1, &b)], &meta, &owner, &1);
    let mut want = vec![(1, 7)];
    want.extend([0, 4, 6, 8, 10, 11, 12, 13, 14, 15, 16, 17, 71, u64::MAX].map(|id| (0, id)));
    want.push((1, 7));
    assert_eq!(got, want);
    assert!(std::panic::catch_unwind(|| batch(vec![(0, &b), (2, &b)], &meta, &owner, &1)).is_err());
}

#[test]
fn first_and_later_poll_panics() {
    struct Counter<'a>(&'a std::cell::Cell<usize>);
    impl Drop for Counter<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }
    for count in [0, 1, 4, 5, 17] {
        let drops = std::cell::Cell::new(0);
        let counter = Counter(&drops);
        let rows = (0..).map(move |n| {
            let _keep = &counter;
            assert!(n < count);
            (n, 0)
        });
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| take(rows))).is_err());
        assert_eq!(drops.get(), 1);
    }
}
