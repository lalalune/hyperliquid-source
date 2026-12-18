use std::collections::{BTreeMap, VecDeque};
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
type Key = [u8; 20];
type State = Option<(bool, u8)>;
type Row = (String, State);
pub enum Map {
    Ring(VecDeque<(Key, State)>),
    Tree(BTreeMap<Key, State>),
}
impl Map {
    fn get(&self, key: Key) -> Option<&State> {
        match self {
            Self::Ring(values) => values
                .binary_search_by(|(k, _)| k.cmp(&key))
                .ok()
                .and_then(|i| values.get(i))
                .map(|(_, v)| v),
            Self::Tree(values) => values.get(&key),
        }
    }
}
#[repr(C)]
pub struct Record {
    prefix: [u64; 111],
    present: Option<String>,
    before_map: [u64; 15],
    map: Option<Map>,
    before_name: [u64; 15],
    name: Box<String>,
    rest: [u64; 13],
}
impl Record {
    fn get(&self, key: Key) -> Option<&State> {
        self.map.as_ref()?.get(key)
    }
}
const _: () = assert!(std::mem::size_of::<Record>() == 0x510);
use rows::Hybrid;
type ResultMap = Hybrid<String, State>;
#[inline(never)]
pub fn collect(query: &Key, input: &[Record]) -> ResultMap {
    let rows = input.iter().filter_map(|r| {
        r.present.as_ref()?;
        let name = r.name.as_str().to_owned();
        let key = *query;
        match r.get(key)? {
            None => Some((name, None)),
            Some(pair) => Some((name, Some(*pair))),
        }
    });
    fn gather<I: Iterator<Item = Row>>(iter: I) -> ResultMap {
        // Keep the FromIterator function externally callable, including sret.
        std::hint::black_box(ResultMap::from_iter::<I> as fn(I) -> ResultMap);
        iter.collect()
    }
    gather(rows)
}
fn main() {
    #[cfg(shared)]
    std::hint::black_box(rows::shared_sort as fn(_) -> _);
    std::hint::black_box(collect as fn(&_, &_) -> _);
}
