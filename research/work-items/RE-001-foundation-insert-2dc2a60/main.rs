// Value layouts from RE-009-i3910-storage-snapshot-drops-wave2/snapshot_drops.rs (MIT).
#![allow(dead_code)]
mod allocator;
#[path="base/src/l1_map/mod.rs"] mod l1_map;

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

pub enum Swap208 {
    Two([Vec<Elem208>; 2]),
    Three([Vec<Elem208>; 2], Vec<Elem208>),
}

pub enum Swap200 {
    Two([Vec<Elem200>; 2]),
    Three([Vec<Elem200>; 2], Vec<Elem200>),
}

const _: () = {
    assert!(std::mem::size_of::<Elem208>() == 208);
    assert!(std::mem::size_of::<Elem200>() == 200);
    assert!(std::mem::size_of::<Swap208>() == 72);
    assert!(std::mem::size_of::<Swap200>() == 72);
};

fn main() {
    std::hint::black_box(l1_map::L1Map::<String, Swap208>::insert as *const ());
    std::hint::black_box(l1_map::L1Map::<String, Swap200>::insert as *const ());
}
