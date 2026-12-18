//! RE-011 #3922. Block receipt iterator and Result destruction layout probe.
//! Only standard library code is compared. The mapper and field drops are opaque.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::hint::black_box;
// As in the batch 7 RPC harness, keep these boundaries out of line
// without changing generic calls into exported GOT calls.
macro_rules! opaque {
    () => {{ let mut a = [0u64; 8]; opaque!(@ a 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40); }};
    (@ $a:ident $($n:literal)*) => { $(
        $a[$n % 8] = black_box($a[($n * 3) % 8] ^ $n);
        if black_box($a[$n % 8] == $n) { black_box(&mut $a); }
    )* };
}

struct Logs<T = u64>([T; 3]);
impl<T> Drop for Logs<T> {
    fn drop(&mut self) {
        opaque!();
        if black_box(false) {
            panic!()
        }
        black_box(self);
    }
}
use jsonrpsee_types::ErrorObjectOwned as Error;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Output = Result<Vec<Reply>, Error>;
#[repr(C)]
struct Reply {
    fee: Option<u128>,
    #[cfg(not(earlier))]
    fields: [u64; 7],
    #[cfg(earlier)]
    fields: [u64; 6],
    logs: Logs,
    tail: [u64; 58],
}
const _: () = {
    assert!(size_of::<Reply>() == 576);
};

// Transaction and input strides at 0x2a2427f and 0x2a24298.
struct Transaction([u64; 42]);
impl Drop for Transaction {
    fn drop(&mut self) {
        opaque!();
        if black_box(false) {
            panic!()
        }
        black_box(self);
    }
}
struct Input([u64; 5]);
#[cfg(not(earlier))]
const CAPTURES: usize = 6;
#[cfg(earlier)]
const CAPTURES: usize = 5;

#[inline(never)]
fn collect_all(tx: Vec<Transaction>, inputs: &[Input], args: [&u64; CAPTURES]) -> Output {
    tx.into_iter()
        .zip(inputs)
        .enumerate()
        .map(move |(i, (t, r))| {
            opaque!();
            black_box((&args, i, t, r));
            black_box(Err(Error::owned(0, "", None::<u8>)))
        })
        .collect()
}
const _: () = {
    assert!(size_of::<Error>() == 56);
    assert!(size_of::<Transaction>() == 336);
    assert!(size_of::<Input>() == 40);
    #[cfg(not(earlier))]
    assert!(std::mem::offset_of!(Reply, logs) == 88);
};
fn main() {
    black_box(collect_all as fn(_, _, _) -> _);
    black_box(std::ptr::drop_in_place::<Output> as unsafe fn(*mut Output));
}
