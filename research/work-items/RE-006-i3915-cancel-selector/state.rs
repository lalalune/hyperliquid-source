#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jem;
    #[global_allocator]
    static ALLOC: Jem = Jem;
    // Same alignment policy as RE-006-node115-orderbook-fde-rebuild.
    fn flags(l: Layout) -> i32 {
        if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }
    // SAFETY: static archive only. Requires the matching prefixed jemalloc
    // ABI at final link. Tests use the platform allocator instead.
    unsafe impl GlobalAlloc for Jem {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if flags(layout) == 0 {
                _rjem_malloc(layout.size())
            } else {
                _rjem_mallocx(layout.size(), flags(layout))
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            _rjem_sdallocx(p, layout.size(), flags(layout));
        }
    }
}
use std::collections::{BTreeMap, VecDeque};
pub enum Map {
    Small(VecDeque<(u64, Row)>),
    Tree(BTreeMap<u64, Row>),
}
// Only the 224-byte pair stride and key position are relevant here.
// The shape of the rest of a secondary entry is a hypothesis.
pub struct Row(pub BTreeMap<u64, Vec<u64>>, pub [u64; 24]);
pub struct State(pub BTreeSet<usize>, pub VecDeque<u64>, pub Map);

#[repr(C)]
pub struct Slot {
    pub tag: u32,
    pub pad: [u8; 188],
    pub skip: bool,
    pub gap: [u8; 47],
    pub id: u64,
    pub tail: [u8; 24],
}
use std::collections::{btree_map, vec_deque, BTreeSet};
enum Secondary<'a> {
    Tree(btree_map::Iter<'a, u64, Row>),
    Small(vec_deque::Iter<'a, (u64, Row)>),
}
impl<'a> Iterator for Secondary<'a> {
    type Item = &'a u64;
    fn next(&mut self) -> Option<&'a u64> {
        match self {
            Self::Tree(i) => i.next().map(|(k, _)| k),
            Self::Small(i) => i.next().map(|(k, _)| k),
        }
    }
}

// With this declaration order rustc 1.95.0 initializes the secondary
// iterator first, but places the primary iterator at offset zero.
struct Both<A, B> {
    second: Option<B>,
    first: Option<A>,
}
impl<T, A: Iterator<Item = T>, B: Iterator<Item = T>> Iterator for Both<A, B> {
    type Item = T;
    fn next(&mut self) -> Option<T> {
        if let Some(a) = &mut self.first {
            if let Some(v) = a.next() {
                return Some(v);
            }
            self.first = None;
        }
        self.second.as_mut()?.next()
    }
}
#[inline(never)]
fn select(s: &State, slab: &Vec<Slot>, all: bool) -> BTreeSet<u64> {
    if all {
        let a =
            s.0.iter()
                .filter_map(|&i| slab.get(i).filter(|r| r.tag != 2).map(|r| r.id));
        Both {
            second: Some(
                match &s.2 {
                    Map::Tree(t) => Secondary::Tree(t.iter()),
                    Map::Small(d) => Secondary::Small(d.iter()),
                }
                .copied(),
            ),
            first: Some(a),
        }
        .collect()
    } else {
        s.0.iter()
            .filter_map(|&i| slab.get(i).filter(|r| r.tag != 2 && !r.skip).map(|r| r.id))
            .collect()
    }
}
#[no_mangle]
pub fn run(s: &State, slab: &Vec<Slot>, all: bool) -> BTreeSet<u64> {
    select(s, slab, all)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offsets() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<State>(), 88);
        assert_eq!(offset_of!(State, 0), 64);
        assert_eq!(offset_of!(State, 2), 32);
        assert_eq!(size_of::<(u64, Row)>(), 224);
        assert_eq!(size_of::<Slot>(), 272);
        assert_eq!(offset_of!(Slot, skip), 192);
        assert_eq!(offset_of!(Slot, id), 240);
    }
    fn slot(tag: u32, skip: bool, id: u64) -> Slot {
        Slot {
            tag,
            skip,
            id,
            pad: [0; 188],
            gap: [0; 47],
            tail: [0; 24],
        }
    }
    fn row() -> Row {
        Row(BTreeMap::new(), [0; 24])
    }
    #[test]
    fn tree_and_exclusions() {
        let slab = vec![
            slot(0, true, 3),
            slot(2, false, 5),
            slot(0, false, 7),
            slot(1, false, 9),
        ];
        let mut state = State(BTreeSet::new(), VecDeque::new(), Map::Tree(BTreeMap::new()));
        assert!(run(&state, &slab, true).is_empty());
        state.0.extend([0, 1, 2, 3, 4, usize::MAX]);
        state.2 = Map::Tree(BTreeMap::from([(7, row()), (0, row()), (u64::MAX, row())]));
        assert_eq!(run(&state, &slab, false), BTreeSet::from([7, 9]));
        assert_eq!(
            run(&state, &slab, true),
            BTreeSet::from([0, 3, 7, 9, u64::MAX])
        );
    }
    #[test]
    fn deque_wrap() {
        let mut d = VecDeque::with_capacity(4);
        for k in 0..d.capacity() as u64 {
            d.push_back((k, row()));
        }
        d.pop_front();
        d.push_back((u64::MAX, row()));
        assert!(!d.as_slices().1.is_empty());
        let expected = d.iter().map(|p| p.0).collect::<BTreeSet<_>>();
        let state = State(BTreeSet::new(), VecDeque::new(), Map::Small(d));
        assert!(run(&state, &vec![], false).is_empty());
        assert_eq!(run(&state, &vec![], true), expected);
    }
}
