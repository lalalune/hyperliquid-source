use indexmap::IndexMap;
use std::collections::VecDeque;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub struct Address([u8; 20]);
#[derive(Default)]
pub struct NonceSet(VecDeque<u64>);
type Rows = IndexMap<Address, NonceSet>;
#[repr(C)]
pub struct Tracker {
    other_maps: [usize; 27],
    nonces: Rows,
}
impl Tracker {
    #[inline(never)]
    pub fn lookup(&mut self, user: &Address) -> &mut NonceSet {
        self.nonces.entry(*user).or_default()
    }
}
#[inline(never)]
fn get(t: &mut Tracker, a: Address) {
    black_box(t.nonces.get(&a).map(|v| v.0.len()));
}
#[inline(never)]
fn ins(t: &mut Tracker, a: Address) {
    t.nonces.insert(a, NonceSet::default());
}
#[inline(never)]
fn ent(t: &mut Tracker, a: Address) {
    t.nonces.entry(a).or_default().0.clear();
}
fn main() {
    black_box(Tracker::lookup as for<'a> fn(&'a mut Tracker, &Address) -> &'a mut NonceSet);
    black_box(get as fn(&mut Tracker, Address));
    black_box(ins as fn(&mut Tracker, Address));
    black_box(ent as fn(&mut Tracker, Address));
}

#[test]
fn creates_only_missing_rows() {
    let mut t = Tracker {
        other_maps: [0; 27],
        nonces: Rows::new(),
    };
    let a = Address([1; 20]);
    let b = Address([2; 20]);
    assert!(t.lookup(&a).0.is_empty());
    t.lookup(&a).0.push_back(u64::MAX);
    assert_eq!(t.lookup(&a).0, [u64::MAX]);
    assert!(t.lookup(&b).0.is_empty());
    assert_eq!(t.nonces.len(), 2);
    assert_eq!(t.nonces.get_index_of(&a), Some(0));
    assert_eq!(t.nonces.get_index_of(&b), Some(1));
    assert_eq!(t.lookup(&a).0, [u64::MAX]);
}
