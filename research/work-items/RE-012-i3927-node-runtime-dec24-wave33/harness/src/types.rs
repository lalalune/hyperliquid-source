//! Stand-in types. The drop order is the declaration order; the offsets are the ones rustc chooses.
use base::{LockName, L0, L1, L2};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    hint::black_box,
    mem::{offset_of, size_of},
    ptr::NonNull,
    sync::Arc,
};

pub type Hash = [u64; 4];
/// A deque of pairs while small, a tree when large.
pub enum Table<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub struct Cache<K, V> {
    order: VecDeque<K>,
    map: Table<K, V>,
    n: [u64; 2],
}
/// Rows that own enough for their drop code to stay a call.
pub struct RowC(BTreeMap<u64, String>, Vec<String>, String, [u64; 5]);
pub struct RowD(BTreeMap<u64, String>, Vec<String>, String, [u64; 3]);
pub struct RowE(Vec<Hash>, Heavy, [u64; 38]);
pub struct RowI(BTreeMap<u64, String>, Vec<String>, String, [u64; 2]);
pub struct Heavy(BTreeMap<u64, String>, Vec<String>, String);
pub struct Named {
    name: String,
    n: [u64; 2],
}
/// Stands for a counted channel sender.
pub struct Sender(NonNull<u64>, [u64; 4]);
/// Stands for an owner with drop code of its own.
pub struct Owner([u64; 8]);
fn opaque(x: &[u64]) {
    black_box(x);
    if black_box(3) == 1 {
        panic!();
    }
}
impl Drop for Sender {
    #[inline(never)]
    fn drop(&mut self) {
        opaque(&self.1);
    }
}
impl Drop for Owner {
    #[inline(never)]
    fn drop(&mut self) {
        opaque(&self.0);
    }
}
pub struct View {
    first: BTreeSet<[u8; 20]>,
    second: BTreeMap<[u64; 2], u64>,
    n: u64,
    on: bool,
}
pub struct Tail {
    owner: Owner,
    a: String,
    b: LockName,
    n: [u64; 8],
}
pub struct Whole {
    a: Cache<Hash, ()>,
    b: Cache<Hash, Hash>,
    c: Table<u64, RowC>,
    d: Table<u64, RowD>,
    e: Table<u64, RowE>,
    f: Cache<u64, Hash>,
    g: Named,
    h: Sender,
    i: Table<u64, RowI>,
    j: View,
    k: Arc<L0>,
    l: Arc<L1>,
    m: Arc<L2>,
    n: Tail,
}
const _: () = {
    assert!(offset_of!(Whole, a) == 0 && offset_of!(Whole, b) == 0x50 && offset_of!(Whole, f) == 0xa0);
    assert!(offset_of!(Whole, g) == 0xf0 && offset_of!(Whole, n) == 0x118 && offset_of!(Whole, c) == 0x1c8);
    assert!(offset_of!(Whole, d) == 0x1e8 && offset_of!(Whole, e) == 0x208 && offset_of!(Whole, i) == 0x228);
    assert!(offset_of!(Whole, j) == 0x248 && offset_of!(Whole, h) == 0x288 && offset_of!(Whole, k) == 0x2b0);
    assert!(size_of::<Whole>() == 0x2c8);
};
