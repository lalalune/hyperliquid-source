#![forbid(unsafe_code)]
use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Iter},
    hint::black_box,
};
fn main() {
    let names: BTreeSet<String> = std::env::args().skip(1).collect();
    let tree: BTreeMap<String, ()> = names.iter().cloned().map(|name| (name, ())).collect();
    check(&tree, &names);
    println!("{names:?}");
}
fn check<'a>(tree: &'a BTreeMap<String, ()>, names: &BTreeSet<String>) {
    let advance = black_box(
        Iter::<String, ()>::next as fn(&mut Iter<'a, String, ()>) -> Option<(&'a String, &'a ())>,
    );
    let mut iter = tree.iter();
    for item in names {
        assert_eq!(advance(&mut iter).unwrap().0, item);
    }
    assert_eq!(advance(&mut iter), None);
}
