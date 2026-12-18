type Key = [u8; 32];
type Addr = [u8; 20];
type Value = [u64; 9];
enum Rows {
    Ring(std::collections::vec_deque::IntoIter<(Key, Value)>),
    Tree(std::collections::btree_map::IntoIter<Key, Value>),
}
impl Iterator for Rows {
    type Item = (Key, Value);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Rows::Ring(i) => i.next(),
            Rows::Tree(i) => i.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Rows::Ring(i) => i.size_hint(),
            Rows::Tree(i) => i.size_hint(),
        }
    }
}
unsafe extern "Rust" {
    safe fn lookup(registry: &usize, k: Key, h: u64) -> Result<Addr, Error>;
}
#[inline(never)]
fn consume(rows: Rows, registry: &usize, h: u64) -> Vec<(Addr, Value)> {
    rows.filter_map(
        #[inline(always)]
        |(k, v)| lookup(registry, k, h).ok().map(|a| (a, v)),
    )
    .collect()
}
fn main() {
    use std::hint::black_box as b;
    b(consume as fn(_, _, _) -> _);
    b(std::collections::btree_map::IntoIter::<Key, Value>::next as fn(&mut _) -> _);
}

const _: () = {
    assert!(size_of::<(Key, Value)>() == 104);
    assert!(size_of::<(Addr, Value)>() == 96);
    assert!(size_of::<Rows>() == 72);
    assert!(size_of::<Result<Addr, Error>>() == 120);
};
