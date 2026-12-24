//! RE-012 #3927 dec24 wave 20: the cold quorum worker on a rayon pool. See ../../README.md.
//! The state, the record, the errors and every callee are layout stand-ins.
#![allow(dead_code)]
mod jem_shim;
use signer::{Chain, Digest, L1Hash, Left, Right, check_left, check_right};
use std::hint::black_box;
use std::sync::LazyLock;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

pub struct Inner {
    body: [u64; 5],
    height: u64,
}
pub struct L1(Box<Inner>);
#[repr(C)]
pub struct State {
    body: [u64; 0x8a],
    l1: L1,
}
pub struct ColdQuorum {
    left: Vec<Left>,
    right: Vec<Right>,
    l1_hash: L1Hash,
}
/// The second buffer and the word after it move as one value.
pub struct Auxiliary {
    bytes: Vec<u8>,
    word: u64,
}
pub struct Captured {
    state: Vec<u8>,
    auxiliary: Auxiliary,
    height: u64,
    l1_hash: L1Hash,
    root: [u8; 32],
}
pub struct Snapshot {
    state: Vec<u8>,
    auxiliary: Auxiliary,
    root: [u8; 32],
}
#[repr(C)]
pub struct Vote {
    height: u64,
    hash: L1Hash,
}
/// Two variants own memory, so that the drop is a call.
#[derive(Debug)]
#[repr(u8)]
pub enum Error {
    Text(String) = 0x2e,
    List(Vec<u64>) = 0x2f,
    NoQuorum = 0x3d,
}
static MODE: LazyLock<Vec<(String, String)>> = LazyLock::new(|| std::env::vars().collect());

#[inline(never)]
fn capture(l1: &L1) -> Captured {
    let height = l1.0.height;
    let state = black_box(vec![1; height as usize]);
    let auxiliary = Auxiliary {
        bytes: black_box(vec![2; height as usize]),
        word: height + 1,
    };
    Captured {
        state,
        auxiliary,
        height,
        l1_hash: L1Hash([height as u8; 32]),
        root: [3; 32],
    }
}
#[inline(never)]
fn digest(vote: &Vote) -> Digest {
    black_box(Digest([vote.height as u8 ^ vote.hash.0[1]; 32]))
}
fn check(chain: Chain, quorum: &ColdQuorum, digest: Digest) -> Result<(), Error> {
    if !check_left(chain, &quorum.left, digest) || !check_right(chain, &quorum.right, digest) {
        return Err(Error::NoQuorum);
    }
    Ok(())
}

pub fn cold_quorum(pool: &rayon_core::ThreadPool, quorum: &ColdQuorum, chain: &Chain, state: &State) -> Snapshot {
    pool.install(move || worker(quorum, *chain, state))
}
#[inline(always)]
fn worker(quorum: &ColdQuorum, chain: Chain, state: &State) -> Snapshot {
    let l1 = &state.l1;
    let Captured {
        state,
        auxiliary,
        l1_hash: computed,
        root,
        ..
    } = capture(l1);
    let mut bytes = [0; 32];
    bytes.copy_from_slice(&quorum.l1_hash.0);
    let expected = L1Hash(bytes);
    assert_eq!(
        computed, expected,
        "cold quorum l1 hash mismatch: computed={computed:?} quorum={expected:?}"
    );
    let vote = digest(&Vote {
        height: l1.0.height,
        hash: quorum.l1_hash,
    });
    check(chain, quorum, vote).unwrap();
    LazyLock::force(&MODE);
    Snapshot { state, auxiliary, root }
}
fn main() {
    black_box(cold_quorum as *const ());
    black_box(signer::same_hash as fn(_, _));
    black_box(Error::Text(String::new()));
}
