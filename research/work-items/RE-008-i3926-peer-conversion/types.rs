// SPDX-License-Identifier: MIT
//! Layouts adapted from RE-008-i3926-commit-pair and the net-utils peer response model.
use std::{
    collections::{BTreeMap, VecDeque},
    num::NonZeroI32,
    sync::Arc,
};
pub type Hash = [u8; 32];
/// Two-form map: a ring of rows, or a tree.
#[derive(Clone)]
pub enum Store<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
#[derive(Clone)]
pub struct Map<K, V> {
    pub store: Store<K, V>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);
/// 12 bytes with a nonzero first word, as chrono's `NaiveDateTime`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time {
    pub date: NonZeroI32,
    pub secs: u32,
    pub nanos: u32,
}
#[derive(Clone, Copy)]
pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}
/// Generic, so its clone is not reduced to a plain copy before monomorphization.
#[derive(Clone)]
pub struct Digest<T>(pub T);
#[derive(Clone)]
pub struct Qc {
    pub a: u64,
    pub b: u64,
    pub round: u64,
    pub d: u64,
    pub e: u64,
    pub hash: Digest<[u8; 32]>,
    pub signatures: Map<User, Signature>,
}
#[derive(Clone)]
pub struct Tc {
    pub round: u64,
    pub qc: Qc,
    pub timeouts: Map<User, (u64, Signature)>,
}
#[derive(Clone)]
pub struct Timeout {
    pub tc: Tc,
    pub qc: Option<Qc>,
}
#[derive(Clone)]
pub enum Justification {
    Quorum(Qc),
    Timeout(Timeout),
}
#[derive(Clone)]
pub struct Block {
    pub proposer: User,
    pub parents: Vec<Hash>,
    pub time: Time,
    pub justification: Justification,
}
#[derive(Clone)]
pub struct Signed {
    pub proof: Signature,
    pub block: Block,
}
#[derive(Debug)]
pub struct VerifiedPayload<P, T> {
    pub payload: P,
    pub hash: Hash,
    pub txs: Vec<(Hash, Arc<T>)>,
}

#[inline(never)]
pub fn grow(
    rows: &mut Vec<VerifiedPayload<Signed, Vec<u8>>>,
    row: VerifiedPayload<Signed, Vec<u8>>,
) {
    rows.push(row)
}
#[inline(never)]
pub fn release(x: Arc<Vec<u8>>) {
    drop(x)
}
