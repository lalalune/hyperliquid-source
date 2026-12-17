//! Two derived Clone impls of payload structs that start with a BTreeMap, node #115 0x5153680 and 0x5133470.
//! Key and value types are stand-ins: BTreeMap clone_subtree is out of line and its call is a relocation field.
use std::collections::BTreeMap;

#[derive(Clone)]
pub struct MapAndWord { pub map: BTreeMap<u64, u64>, pub word: u64 }

#[derive(Clone)]
pub struct MapWordAndRest { pub map: BTreeMap<u64, u64>, pub word: u64, pub rest: [u64; 9] }

#[inline(never)]
pub fn clone_map_and_word(a: &MapAndWord) -> MapAndWord { a.clone() }

#[inline(never)]
pub fn clone_map_word_and_rest(b: &MapWordAndRest) -> MapWordAndRest { b.clone() }

fn main() {
    let a = std::hint::black_box(None::<&MapAndWord>);
    let b = std::hint::black_box(None::<&MapWordAndRest>);
    if let (Some(a), Some(b)) = (a, b) {
        std::hint::black_box((clone_map_and_word(a), clone_map_word_and_rest(b)));
    }
}
