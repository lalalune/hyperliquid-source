#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod l1_map;
use l1_map::L1Map;
use std::{collections::{BTreeMap, BTreeSet, VecDeque}, hint::black_box, mem::ManuallyDrop, ptr::drop_in_place};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes<const N: usize>([u8; N]);
type Address = Bytes<20>;
type Id = Bytes<32>;
#[repr(C)]
pub struct P2<A, B>(A, B);
#[repr(C)]
pub struct P3<A, B, C>(A, B, C);
#[repr(C)]
pub struct P4<A, B, C, D>(A, B, C, D);
#[repr(u64)]
#[derive(Clone, Copy)]
pub enum Flag { A, B }
#[repr(u32)]
#[derive(Clone, Copy)]
pub enum Flag32 { A, B }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Small { A, B, C, D }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Eight { A, B, C, D, E, F, G, H }
/// Fifteen unit values around an eight-value enum, one byte.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Nested { A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, In(Eight) }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Ten { A, B, C, D, E, F, G, H, I, J }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mid { In(Ten), A, B, C, D, E, F, G, H }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Deep { In(Mid), A, B, C, D, E, F }

#[repr(C)]
pub struct Row(L1Map<u64, [u64; 3]>, [u64; 7]);
pub enum Choice { First, Second, Full(String, Vec<Row>, u64) }

/// Large, out-of-line destructor.
#[repr(C)]
pub struct Large<const WORDS: usize>(String, Vec<[u64; 4]>, Option<Box<dyn Fn()>>, Option<Vec<[u64; 6]>>, Vec<String>,
    Option<Vec<String>>, Vec<[u64; 2]>, Option<Box<dyn Fn()>>, [u64; WORDS]);
type Writer = Large<0>;
#[repr(u64)]
#[derive(Clone, Copy)]
pub enum Act134 { A, Last = 133 }
#[repr(C)]
pub struct Global(Act134, Large<7>);
pub struct Voting { action: Option<Global>, seen: L1Map<Global0, [u64; 1]> }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Global0([u64; 37]);

pub enum Who { A(u64), B(u64), C(BTreeSet<Address>) }
pub struct Vault { name: String, note: String, rows: L1Map<u64, [u64; 8]>, who: Who, rest: [u64; 9] }
#[repr(C)]
pub struct Market(Flag, [u64; 4], String, VecDeque<u64>, VecDeque<u64>, [u64; 3], Option<Writer>, Option<Writer>, [u64; 13]);

#[repr(C)]
pub struct Body { a: [u64; 5], words: Vec<u64>, b: [u64; 2], blocks: Option<Vec<[u64; 4]>>, c: [u64; 12] }
pub enum Tagged { First(u32, Body), Second(u32, Body), Third(u64, Body) }
pub struct Bundle { set: BTreeMap<u64, ()>, queue: VecDeque<u64>, rows: L1Map<u64, Tagged> }

/// Two fields that are dropped in the reverse of their memory order.
#[repr(C)]
pub struct Reversed<A, B>(ManuallyDrop<A>, ManuallyDrop<B>);
impl<A, B> Drop for Reversed<A, B> {
    #[inline(always)]
    fn drop(&mut self) {
        // SAFETY: each field is dropped once, here.
        unsafe { ManuallyDrop::drop(&mut self.1); ManuallyDrop::drop(&mut self.0) }
    }
}
#[repr(C)]
pub struct Side([u64; 4], Option<Vec<[u64; 4]>>, [u64; 9]);
pub enum Sided { A(u32, Side), B(u32, Side) }
#[repr(C)]
pub struct Half(Reversed<Option<Sided>, Option<Vec<[u64; 4]>>>, [u64; 16]);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Slot { user: Address, nonce: Option<u64>, time: u64 }
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pair<A, B>(A, B);
#[repr(C)]
pub struct Rec<const N: usize>([u64; 6], Half, Half, [u64; N]);

#[inline(never)]
pub fn from_rows<K: Ord, V>(rows: Vec<(K, V)>) -> BTreeMap<K, V> { rows.into_iter().collect() }
#[inline(never)]
pub fn from_ring<K: Ord, V>(rows: VecDeque<(K, V)>) -> BTreeMap<K, V> { rows.into_iter().collect() }

fn tree<K: Ord, V>() {
    black_box(from_rows::<K, V> as *const ());
    black_box(from_ring::<K, V> as *const ());
    black_box(drop_in_place::<V> as *const ());
}

#[inline(never)]
pub fn tree_rows<K, V>(tree: BTreeMap<K, V>) -> Vec<(K, V)> { tree.into_iter().collect() }
#[inline(never)]
pub fn tree_drop<K, V>(tree: BTreeMap<K, V>) { drop(tree) }
fn nested<K, V>() {
    black_box(tree_rows::<K, V> as *const ());
    black_box(tree_drop::<K, V> as *const ());
}

pub fn keep() {
    nested::<u64, [u64; 12]>();
    nested::<u64, [u64; 11]>();
    nested::<u64, [u64; 8]>();
    nested::<u64, [u32; 3]>();
    nested::<Address, u64>();
    nested::<u64, u64>();
    nested::<Id, ()>();
    nested::<(), ()>();
    nested::<u64, [u64; 4]>();
    nested::<Address, ()>();
    nested::<u64, [u64; 3]>();
    nested::<u64, Tagged>();
    nested::<Small, BTreeSet<Address>>();
    nested::<Global0, [u64; 1]>();
    nested::<u64, ()>();
    tree::<Address, Choice>();
    tree::<Nested, BTreeSet<Address>>();
    tree::<(), Voting>();
    tree::<Pair<u64, u8>, Vec<Rec<3>>>();
    tree::<u64, Vec<Rec<1>>>();
    tree::<u64, P3<L1Map<Address, u64>, L1Map<u64, u64>, BTreeSet<Address>>>();
    tree::<Id, P2<L1Map<u64, [u64; 12]>, L1Map<u64, [u64; 11]>>>();
    tree::<Id, P2<L1Map<Id, ()>, L1Map<(), ()>>>();
    tree::<Address, P4<L1Map<u64, [u64; 8]>, u64, L1Map<u64, [u32; 3]>, [u64; 6]>>();
    tree::<(), P2<L1Map<u64, [u64; 12]>, L1Map<u64, [u64; 8]>>>();
    tree::<Slot, ()>();
    tree::<Address, Vault>();
    tree::<u64, P3<P2<Flag, u64>, L1Map<u64, [u64; 4]>, BTreeSet<Address>>>();
    tree::<Address, P2<Option<Vec<[u64; 2]>>, [u64; 2]>>();
    tree::<u32, P3<String, L1Map<u64, [u64; 4]>, u64>>();
    tree::<Address, P3<String, L1Map<Small, BTreeSet<Address>>, [u64; 3]>>();
    tree::<Address, Bundle>();
    tree::<u64, Market>();
    tree::<Eight, Market>();
    tree::<Deep, Market>();
    tree::<u64, P3<L1Map<u64, u64>, L1Map<u64, [u64; 4]>, [u64; 12]>>();
    tree::<Address, Writer>();
    tree::<Eight, P3<String, Writer, [u64; 5]>>();
    tree::<u64, P2<Flag32, Large<2>>>();
}
const _: () = {
    assert!(size_of::<Global0>() + 8 == 304 && size_of::<Voting>() == 272 && size_of::<Vault>() == 184);
    assert!(size_of::<Market>() == 608 && size_of::<Tagged>() == 216 && size_of::<Nested>() == 1 && size_of::<Deep>() == 1);
    assert!(size_of::<Half>() == 288 && size_of::<Rec<3>>() == 648 && size_of::<Rec<1>>() == 632 && size_of::<Bundle>() == 88);
    assert!(size_of::<P2<Flag32, Large<2>>>() == 200);
};
