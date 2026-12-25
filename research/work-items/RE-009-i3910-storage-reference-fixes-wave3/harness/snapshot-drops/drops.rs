#![forbid(unsafe_code)]
//! RE-009 #3910 Wave 3: BTreeMap<String, Swap<Elem>> IntoIter drops (0x2480b30, 0x24832e0)
//! with real 952-byte Swap208 / Swap200 drops (0x2428410, 0x2428930) and 297-byte Node168 drop (0x230af10).
#[cfg(not(test))]
extern crate jem_shim;

#[cfg(not(test))]
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

use std::any::Any;
use std::collections::BTreeMap;
use std::hint::black_box;

pub struct Node168 {
    pub a: Vec<u8>,
    pub b: Vec<u8>,
    pub children: Vec<Node168>,
    pub c: Vec<u8>,
    pub pad: [u64; 9],
}

#[repr(u64)]
pub enum Elem208 {
    A([u64; 3], Node168),
    B(Node168, [u64; 4]),
}

#[repr(u64)]
pub enum Elem200 {
    A([u64; 3], Node168),
    B(Node168, [u64; 3]),
}

pub enum Swap<E> {
    Two([Vec<E>; 2]),
    Three([Vec<E>; 2], Vec<E>),
}

#[cfg(not(test))]
fn keep<E: 'static>() {
    let mut map: BTreeMap<String, Swap<E>> = BTreeMap::new();
    map.insert(String::new(), Swap::Two([Vec::new(), Vec::new()]));
    let mut objs: Vec<Box<dyn Any>> = vec![
        Box::new(map.into_iter()),
        Box::new(Swap::<E>::Two([Vec::new(), Vec::new()])),
    ];
    #[cfg(ctl_split_vec_drop)]
    objs.push(Box::new(Vec::<E>::new()));
    black_box(objs);
}

#[cfg(not(test))]
fn main() {
    keep::<Elem208>();
    keep::<Elem200>();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_node(tag: u8, children: Vec<Node168>) -> Node168 {
        Node168 {
            a: vec![tag],
            b: vec![tag, tag],
            children,
            c: vec![0xff],
            pad: [tag as u64; 9],
        }
    }

    #[test]
    fn snapshot_node_and_elem_sizes_match_node115() {
        assert_eq!(std::mem::size_of::<Node168>(), 168);
        assert_eq!(std::mem::size_of::<Elem208>(), 208);
        assert_eq!(std::mem::size_of::<Elem200>(), 200);
        assert_eq!(std::mem::size_of::<Swap<Elem208>>(), 72);
        assert_eq!(std::mem::size_of::<Swap<Elem200>>(), 72);
    }

    #[test]
    fn btreemap_into_iter_drops_recursive_swaps_cleanly() {
        let mut m208: BTreeMap<String, Swap<Elem208>> = BTreeMap::new();
        let leaf = mk_node(1, vec![]);
        let parent = mk_node(2, vec![leaf]);
        m208.insert(
            "a".to_string(),
            Swap::Three([vec![Elem208::A([1, 2, 3], parent)], vec![]], vec![]),
        );
        m208.insert(
            "b".to_string(),
            Swap::Two([vec![Elem208::B(mk_node(3, vec![]), [4, 5, 6, 7])], vec![]]),
        );
        let it208 = m208.into_iter();
        drop(it208);

        let mut m200: BTreeMap<String, Swap<Elem200>> = BTreeMap::new();
        m200.insert(
            "k".to_string(),
            Swap::Two([vec![Elem200::A([9, 8, 7], mk_node(4, vec![]))], vec![]]),
        );
        drop(m200.into_iter());
    }
}
