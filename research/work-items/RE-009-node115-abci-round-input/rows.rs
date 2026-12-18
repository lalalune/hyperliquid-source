use std::collections::{BTreeMap, btree_map, vec_deque};
use std::ptr::drop_in_place as glue;

type K = [u8; 20];
type V = BTreeMap<u64, ()>;

pub enum Rows {
    Ring(vec_deque::IntoIter<(K, V)>),
    Tree(btree_map::IntoIter<K, V>),
}

const _: () = {
    assert!(size_of::<Rows>() == 72);
    assert!(size_of::<(K, V)>() == 48);
    assert!(size_of::<V>() == 24);
};

fn main() {
    use std::hint::black_box as b;
    b(btree_map::IntoIter::<K, V>::next as fn(&mut _) -> _);
    b(btree_map::IntoIter::<u64, ()>::next as fn(&mut _) -> _);
    b(glue::<V> as unsafe fn(_));
    b(glue::<btree_map::IntoIter<K, V>> as unsafe fn(_));
    b(glue::<Rows> as unsafe fn(_));
}
