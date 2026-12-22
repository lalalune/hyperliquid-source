#[derive(Serialize)]
pub struct ReadPrecompileInput {
    pub input: Data,
    pub gas_limit: u64,
}
use std::collections::{btree_map, vec_deque, VecDeque};
pub enum Calls<K, V> {
    Rows(VecDeque<(K, V)>),
    Map(BTreeMap<K, V>),
}
pub enum Iter<'a, K, V> {
    Rows(vec_deque::Iter<'a, (K, V)>),
    Map(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Iter::Rows(r) => r.next().map(|(k, v)| (k, v)),
            Iter::Map(m) => m.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Iter::Rows(r) => r.size_hint(),
            Iter::Map(m) => m.size_hint(),
        }
    }
}
impl<K: Serialize, V: Serialize> Serialize for Calls<K, V> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let it = match self {
            Calls::Rows(r) => Iter::Rows(r.iter()),
            Calls::Map(m) => Iter::Map(m.iter()),
        };
        s.collect_seq(it)
    }
}

#[test]
fn pair_paths() {
    use std::mem::{offset_of, size_of};
    type Record = (ReadPrecompileInput, ReadPrecompileResult);
    assert_eq!(size_of::<Record>(), 88);
    assert_eq!(offset_of!(Record, 1), 40);
    assert_eq!(size_of::<Iter<ReadPrecompileInput, ReadPrecompileResult>>(), 72);
    let mut rows = VecDeque::with_capacity(3);
    for i in 0..3u8 {
        rows.push_back((i, i+1));
    }
    rows.pop_front();
    rows.push_back((3, 4));
    assert!(!rows.as_slices().1.is_empty());
    let map = rows.iter().copied().collect::<BTreeMap<_,_>>();
    for calls in [Calls::Rows(rows), Calls::Map(map)] {
        assert_eq!(serde_json::to_string(&calls).unwrap(), "[[1,2],[2,3],[3,4]]");
    }
    assert_eq!(serde_json::to_string(&Calls::<u8,u8>::Rows(VecDeque::new())).unwrap(), "[]");
    assert_eq!(serde_json::to_string(&Calls::<u8,u8>::Map(BTreeMap::new())).unwrap(), "[]");
}
