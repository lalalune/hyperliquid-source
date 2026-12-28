use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
type Key = u64;
type Small = [u64; 4];
type Large = [u64; 22];
pub enum Map<V> {
    Tree(BTreeMap<Key, V>),
    Ring(VecDeque<(Key, V)>),
}
enum Rows<'a> {
    Tree(btree_map::Iter<'a, Key, Large>),
    Ring(vec_deque::Iter<'a, (Key, Large)>),
}
impl<'a> Iterator for Rows<'a> {
    type Item = (&'a Key, &'a Large);
    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Tree(t) => step(t),
            Self::Ring(r) => r.next().map(|(k, v)| (k, v)),
        }
    }
}
#[repr(C)]
pub struct Args<'a>(&'a Small, &'a Large, usize, &'a Key, usize);
extern "Rust" {
    fn visit(args: &Args, state: usize) -> usize;
}
#[no_mangle]
pub fn join(a: &Map<Small>, b: &Map<Large>, x: usize, y: usize) -> usize {
    let rows = match b {
        Map::Tree(t) => Rows::Tree(t.iter()),
        Map::Ring(r) => Rows::Ring(r.iter()),
    };
    let mut state = 0usize;
    for (&k, v) in rows {
        let hit = match a {
            Map::Tree(t) => t.get(&k),
            Map::Ring(r) => search(r, &k).ok().and_then(|i| r.get(i)).map(|p| &p.1),
        };
        if let Some(s) = hit {
            state = unsafe { visit(&Args(s, v, x, &k, y), state) };
        }
    }
    state
}
#[inline(never)]
fn step<'a>(t: &mut btree_map::Iter<'a, Key, Large>) -> Option<(&'a Key, &'a Large)> {
    t.next()
}
#[inline(never)]
fn search(r: &VecDeque<(Key, Small)>, k: &Key) -> Result<usize, usize> {
    r.binary_search_by(|p| p.0.cmp(k))
}
