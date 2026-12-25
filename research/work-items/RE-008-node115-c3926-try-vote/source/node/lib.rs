//! Clean-room model of the #115 consensus state: the vote on a proposal. MIT.
#![allow(dead_code)]
use bl::{Address, types::*};
use std::hint::black_box;

macro_rules! fill { ($e:expr) => { seven!(seven!($e)) }; }
macro_rules! seven { ($e:expr) => {{ $e; $e; $e; $e; $e; $e; $e }}; }
pub mod state {
use super::*;
use bl::{l1_map::L1Map, fifo::{Fifo, FifoSet}};
use std::collections::BTreeSet;
use std::sync::Arc;

pub struct SignedVote { pub vote: Vote, pub signature: Signature }
/// What this node asks its peers for.
pub struct Request { pub words: [u64; 5] }
pub enum Message {
    Block(SignedBlock), Split(Arc<u64>, Arc<u64>), Vote { vote: SignedVote, to: Address }, Qc(Qc), Tc(Tc),
    Status(String), Peer([u64; 12]), Bytes(Arc<Vec<u8>>), Request(Request),
}
#[repr(C)]
pub struct Pool {
    committed: FifoSet<Hash>, nonces: Fifo<(Address, u64), Hash>, p2: [u64; 45],
    blocks: L1Map<Hash, SignedBlock>, p3: [u64; 4], policy: Policy, p4: [u64; 15], committed_round: u64, first_round: u64, cell: std::cell::Cell<u32>,
}
fn admit(nonces: &Fifo<(Address, u64), Hash>, policy: &Policy, hash: &Hash, batch: &Batch) -> Result<(), Error> {
    if let Some(by) = nonces.get(&(batch.signer, batch.nonce)) { return Err(Error::NonceTaken { batch: *hash, by: *by }); }
    policy.check(hash, batch)
}
pub enum Ancestor<'a> { First(u64), Block(&'a Block) }
impl Ancestor<'_> {
    fn time(&self) -> Time { match self { Ancestor::First(_) => Time::EPOCH, Ancestor::Block(block) => block.time } }
}

impl Pool {
    #[inline(never)]
    fn batch(&self, hash: Hash) -> Option<&Batch> { check(self); check(&hash); black_box(None) }
    #[inline(never)]
    fn request(&self, now: &Time, hash: Hash, reason: u32) -> Option<Request> { check(self); check(&(now, &hash, reason)); black_box(None) }
    #[inline(never)]
    fn ancestors(&self, first: &Qc) -> Result<BTreeSet<Hash>, Hash> { check(self); check(first); black_box(Err([0; 32])) }
    fn ancestor(&self, hash: Hash) -> Option<Ancestor<'_>> {
        if hash == [0; 32] { return Some(Ancestor::First(self.first_round)); }
        self.blocks.get(&hash).map(|signed| Ancestor::Block(&signed.block))
    }
    fn choose(&self, now: Time, round: u64) -> Result<Option<Block>, Request> {
        if round <= self.committed_round { return Ok(None); }
        let Some(signed) = self.blocks.values().find(|signed| signed.block.round() == round) else { return Ok(None) };
        let block = &signed.block;
        let mut next = Ancestor::Block(block);
        while let Ancestor::Block(at) = next {
            if at.round() <= self.committed_round { break; }
            let hash = digest(at);
            if at.batches.iter().any(|batch| self.batch(*batch).is_none()) {
                let Some(request) = self.request(&now, hash, 3) else { return Ok(None) };
                return Err(request);
            }
            let hash = at.parent.qc().hash;
            let Some(parent) = self.ancestor(hash) else {
                let Some(request) = self.request(&now, hash, 4) else { return Ok(None) };
                return Err(request);
            };
            if at.time <= parent.time() { return Ok(None); }
            next = parent;
        }
        let Ok(seen) = self.ancestors(block.parent.qc()) else { return Ok(None) };
        let mut size = 0u64;
        for &hash in &block.batches {
            let Some(batch) = self.batch(hash) else { return Ok(None) };
            match admit(&self.nonces, &self.policy, &hash, batch) { Ok(()) => {} Err(_error) => return Ok(None) }
            if seen.contains(&hash) || self.committed.contains(&hash) { return Ok(None); }
            let bytes = batch.body.len() as u64;
            let (total, overflow) = size.overflowing_add(bytes);
            size = if overflow { size.saturating_add(bytes) } else { total };
        }
        if size > 5_000_000 { return Ok(None); }
        Ok(Some(block.clone()))
    }
}
pub enum Signable<'a> { Block(&'a Block), Vote(&'a Vote) }
#[inline(never)]
fn digest_of(what: &Signable) -> Hash { check(what); black_box([0; 32]) }
fn digest(block: &Block) -> Hash { digest_of(&Signable::Block(block)) }
pub struct Key([u64; 19]);
#[inline(never)]
fn sign(vote: Vote, key: &Key) -> SignedVote { check(&vote); check(key); SignedVote { vote, signature: black_box(Signature([0; 18])) } }

#[repr(C)]
pub struct State {
    head: [u64; 23], pool: Pool, p0: [u64; 5], queue: Vec<Message>, p1: [u64; 118], selector: Selector, left: bool, p2: [u64; 65],
    round: u64, voted: u64, p3: u64, key: Key, earliest: Time, clock: Time, p4: [u32; 6], me: Address, paced: bool,
}
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Pool, nonces) == 0x50 && offset_of!(Pool, blocks) == 0x208);
    assert!(offset_of!(Pool, policy) == 0x248 && offset_of!(Pool, committed_round) == 0x2c8);
    assert!(offset_of!(State, pool) == 0xb8 && offset_of!(State, queue) == 0x3c0 && offset_of!(State, selector) == 0x788);
    assert!(offset_of!(State, left) == 0x8d0 && offset_of!(State, round) == 0xae0 && offset_of!(State, key) == 0xaf8);
    assert!(offset_of!(State, earliest) == 0xb90 && offset_of!(State, clock) == 0xb9c && offset_of!(State, me) == 0xbc0 && offset_of!(State, paced) == 0xbd4);
    assert!(size_of::<Block>() == 0x130 && size_of::<SignedBlock>() == 0x178 && size_of::<Message>() == 0x178 && size_of::<SignedVote>() == 0xa8);
    assert!(size_of::<Error>() == 72 && offset_of!(Batch, body) == 0x38);
};
impl State {
    fn is_validator(&self, epoch: u64) -> bool {
        match self.selector.stakes(epoch) { Ok(stakes) => stakes.contains_key(&{ self.me }), Err(_error) => false }
    }
    #[inline(never)]
    pub fn try_vote(&mut self) {
        if self.clock < self.earliest { return; }
        let now = self.clock;
        let round = self.round;
        if round <= self.voted { return; }
        let block = match self.pool.choose(now, round) {
            Ok(None) => return,
            Err(request) => { self.queue.push(Message::Request(request)); return; }
            Ok(Some(block)) => block,
        };
        let vote = Vote::new(self.me, &block);
        if !self.is_validator(vote.epoch) || self.left { cached_arguments(); return; }
        if block.time.seconds_since(self.clock) > 3.5 { return; }
        let vote = sign(vote, &self.key);
        match self.selector.leader(block.round().saturating_add(1), vote.vote.epoch) {
            Ok(to) => {
                self.voted = vote.vote.round;
                self.earliest = self.clock.after(if self.paced { 0.05 } else { 0.0 });
                self.queue.push(Message::Vote { vote, to });
            }
            Err(_error) => {}
        }
    }
}
/// Weight that keeps this module in a codegen unit of its own.
pub fn weight<const N: u64>(mut x: u64) -> u64 { bl::weigh!(x, N); x }
/// More callers of what the vote calls, as in #115, so that those functions stay calls.
#[inline(never)]
pub fn others(state: &mut State, block: &Block, message: Message, vote: Vote, qc: &Qc, hash: &Hash) {
    let copy = block.clone(); check(&copy); drop(copy);
    let copy = block.clone(); check(&copy); drop(copy);
    state.queue.push(message);
    check(&digest(block));
    check(&digest_of(&Signable::Vote(&vote)));
    check(&sign(vote, &state.key).vote.round);
    check(&state.pool.ancestors(qc).is_ok());
    check(&state.pool.request(&state.earliest, *hash, 1).is_some());
    check(&state.pool.blocks.iter().map(|(_, b)| b.block.round()).max());
    check(&state.pool.blocks.get(hash).is_some());
    check(&state.pool.committed.contains(hash));
    check(&state.pool.nonces.get(&(state.me, state.round)));
    state.queue.push(Message::Bytes(Default::default()));
}
#[inline(never)]
pub fn drops(a: Message, b: Block, c: Parent, d: Error, e: BTreeSet<Hash>, f: Error, g: Parent, h: Message, i: BTreeSet<Hash>) {
    drop(a); check(&1); drop(b); check(&2); drop(c); check(&3); drop(d); check(&4); drop(e); check(&5); drop(f); check(&6); drop(g); check(&7); drop(h); check(&8); drop(i);
}
}
use state::*;
pub mod second {
use super::*;
use std::collections::BTreeSet;
#[inline(never)]
pub fn owned(a: std::collections::BTreeMap<Address, Signature>, b: std::collections::BTreeMap<Address, TimeoutSignature>) {
    for row in a { check(&row); }
    for row in b { check(&row); }
}
/// More users of ordered maps and rings.
#[inline(never)]
pub fn first_row<const N: usize>(rows: &std::collections::BTreeMap<[u8; N], u8>) -> bool { rows.iter().next().is_some() }
#[inline(never)]
pub fn ring_has<const N: usize>(rows: &std::collections::VecDeque<[u8; N]>, key: &[u8; N]) -> bool { rows.binary_search(key).is_ok() }
#[inline(never)]
pub fn tree_has<const N: usize>(rows: &std::collections::BTreeMap<[u8; N], u16>, key: &[u8; N]) -> bool { rows.contains_key(key) }
#[inline(never)]
pub fn users() {
    macro_rules! all { ($($n:literal)*) => { $(black_box(tree_has::<$n> as *const ());)* }; }
    all!(3 4 5 6 7 8 9 10);
}
/// More readers of the trees.
#[inline(never)]
pub fn readers(a: &std::collections::BTreeMap<Hash, SignedBlock>, b: &BTreeSet<Hash>, c: &std::collections::BTreeMap<(Address, u64), Hash>, hash: &Hash, key: &(Address, u64)) {
    fill!(check(&a.get(hash).is_some()));
    fill!(check(&b.contains(hash)));
    fill!(check(&c.get(key).is_some()));
    fill!(check(&b.contains(hash)));
    let mut rows = a.iter();
    fill!(check(&rows.next().is_some()));
}
}
#[inline(never)]
pub fn weights(mut x: u64) -> u64 {
    macro_rules! all { ($($n:literal)*) => { $(x ^= bl::l1_map::weight::<$n>(x);)* $(x ^= bl::fifo::weight::<$n>(x);)* $(x ^= state::weight::<$n>(x);)* }; }
    all!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29);
    x
}
#[inline(never)]
pub fn keep() { black_box(weights as *const ()); black_box([State::try_vote as *const (), others as *const (), second::readers as *const (), second::users as *const (), second::owned as *const (), drops as *const ()]); }
