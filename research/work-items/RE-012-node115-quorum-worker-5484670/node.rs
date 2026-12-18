use l1::{L1Hash, ReductionNode as Node};
use std::hint::black_box;
pub struct L1Inner {
    pub pad: [u64; 5],
    pub height: u64,
}
pub struct L1 {
    pub inner: Box<L1Inner>,
}
pub struct Computed {
    pub state: Vec<u8>,
    pub aux: Vec<u8>,
    pub metadata: u64,
    pub height: u64,
    pub hash: L1Hash,
    pub root: [u8; 32],
}
#[repr(C)]
// The auxiliary vector and metadata have no established semantic names.
pub struct Aggregate(Vec<u8>, (Vec<u8>, u64));
#[inline(never)]
// encode, tree and combine retain the call ABI and possible unwind edges only.
fn encode(l1: &L1, opt: &mut Option<&str>, flag: u32) -> Aggregate {
    black_box((l1, opt, flag));
    assert!(black_box(flag) != 0);
    black_box(Aggregate(Vec::new(), (Vec::new(), l1.inner.height)))
}
#[inline(never)]
fn tree(l1: &L1Inner, flag: u32) -> Node {
    black_box((l1, flag));
    assert!(black_box(flag) != 0);
    black_box(Node::Nested(Vec::new()))
}
#[inline(never)]
fn combine(args: &(&[u8], &[u8; 32], &u64), flag: u32) -> L1Hash {
    black_box((args, flag));
    assert!(black_box(flag) != 0);
    black_box(L1Hash([0; 32]))
}
#[inline(never)]
pub fn compute(l1: &L1) -> Computed {
    let height = l1.inner.height;
    let Aggregate(state, (aux, metadata)) = encode(l1, &mut None, 1);
    let root = l1::digest(&tree(&l1.inner, 1));
    let hash = submit(state.as_slice(), root, height);
    Computed {
        state,
        aux,
        metadata,
        height,
        hash,
        root,
    }
}

#[inline(always)]
fn submit(data: &[u8], digest: [u8; 32], height: u64) -> L1Hash {
    combine(&(data, &digest, &height), 1)
}
pub fn keep() {
    black_box((encode as *const (), tree as *const (), combine as *const ()));
}
const _: () = {
    assert!(size_of::<Computed>() == 128);
    assert!(size_of::<Aggregate>() == 56);
    assert!(std::mem::offset_of!(Computed, height) == 56);
    assert!(std::mem::offset_of!(Computed, hash) == 64);
    assert!(std::mem::offset_of!(Computed, root) == 96);
};
