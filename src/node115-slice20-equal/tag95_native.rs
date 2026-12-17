//! Native collections for the selector-2 equality path at #115 0x4e079e0.
//! Only valid, initialized collections are inputs. Use tag95_headers and
//! tag95_records for offset images. Neither representation is transmuted.
extern crate alloc;
use self::alloc::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
type Key = [u8; 20];
type Pair = (Key, u64);
pub enum Items {
    Tree(BTreeMap<Key, u64>),
    Queue(VecDeque<Pair>),
}
enum Entries<'a> {
    Tree(btree_map::Iter<'a, Key, u64>),
    Queue(vec_deque::Iter<'a, Pair>),
}
impl Items {
    fn len(&self) -> usize {
        match self {
            Self::Tree(t) => t.len(),
            Self::Queue(q) => q.len(),
        }
    }
    fn entries(&self) -> Entries<'_> {
        match self {
            Self::Tree(t) => Entries::Tree(t.iter()),
            Self::Queue(q) => Entries::Queue(q.iter()),
        }
    }
}
impl<'a> Iterator for Entries<'a> {
    type Item = (&'a Key, &'a u64);
    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Tree(t) => t.next(),
            Self::Queue(q) => q.next().map(|(k, v)| (k, v)),
        }
    }
}
#[inline(never)]
fn same(a: Entries<'_>, b: Entries<'_>) -> bool {
    a.eq(b)
}
/// Compare in iteration order. Queue entries are neither sorted nor deduplicated.
pub fn equal(a: &Items, b: &Items) -> bool {
    a.len() == b.len() && same(a.entries(), b.entries())
}
