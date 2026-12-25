use serde::{__private229::ser::content::ContentSerializer, Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
struct PerpCoin(String);
#[derive(Serialize)]
struct DecimalString(String);
#[derive(Serialize)]
struct Unvalidated<T>(T);
type Rows<'a> = cursor::PairIter<'a, Unvalidated<PerpCoin>, Unvalidated<DecimalString>>;
fn main() {
    type S = ContentSerializer<serde_json::Error>;
    black_box(S::serialize_newtype_struct::<String> as fn(_, _, _) -> _);
    black_box(S::collect_seq::<Rows> as fn(_, _) -> _);
}
mod cursor {
    use std::collections::{btree_map, vec_deque};
    pub enum PairIter<'a, K, V> {
        Deque(vec_deque::Iter<'a, (K, V)>),
        Tree(btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for PairIter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                PairIter::Tree(it) => it.next(),
                PairIter::Deque(it) => it.next().map(|(k, v)| (k, v)),
            }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            match self {
                PairIter::Deque(it) => it.size_hint(),
                PairIter::Tree(it) => it.size_hint(),
            }
        }
    }
}
