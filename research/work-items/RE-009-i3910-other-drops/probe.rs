// Independent diagnostic and allocation stand-ins. Compile only.
use std::{collections::{BTreeSet, VecDeque}, fmt, hint::black_box as keep};

#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct BookOrderKey(u64);

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Stage { CertifiedTwoChain, CommitTx, CommitBlock, VoteTx, VoteBlock, Propose }

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Validator([u8; 20]);

#[inline(never)]
fn join(parts: &[Vec<u8>]) -> Vec<u8> { parts.concat() }

#[inline(never)]
fn shrink(d: &mut VecDeque<[u64;7]>, n: usize) { d.shrink_to(n) }

#[inline(never)]
fn trace<T: fmt::Debug>(values: &BTreeSet<T>) -> String {
    format!("{:?}", *values)
}

#[inline(never)]
fn step<K>(iter: &mut std::collections::btree_map::Iter<K, ()>) {
    keep(iter.next());
    keep(iter.next());
    keep(iter.next());
}

fn main() {
    keep(join as fn(&[Vec<u8>]) -> Vec<u8>);
    keep(shrink as fn(&mut VecDeque<[u64;7]>,usize));
    keep(trace::<BookOrderKey> as fn(&BTreeSet<BookOrderKey>) -> String);
    keep(trace::<Stage> as fn(&BTreeSet<Stage>) -> String);
    keep(trace::<Validator> as fn(&BTreeSet<Validator>) -> String);
    keep(step::<BookOrderKey> as *const ());
    keep(step::<Stage> as *const ());
    keep(step::<Validator> as *const ());
}
