//! Model of node #115 `consensus` state functions (copied from RE-008 batch 21) plus the 304-byte
//! block clone at 0x2e32e60. MIT. Names are descriptive, not recovered.
use rules::*;
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::sync::Arc;

/// Sized jemalloc entry points under their prefixed names. Alignments of at most
/// sixteen bytes that do not exceed the size need no flags.
struct SizedAlloc;

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

#[inline(always)]
fn align_flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for SizedAlloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match align_flags(&layout) {
            0 => _rjem_malloc(layout.size()),
            flags => _rjem_mallocx(layout.size(), flags),
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), align_flags(&layout))
    }
}

#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;

/// The fields of the consensus state that these methods read.
#[repr(C)]
pub struct State {
    _a: [u64; 112],
    pub committed: u64,
    _b: [u64; 7],
    pub queue: Vec<Message>,
    _c: [u64; 111],
    pub high_qc_round: u64,
    _d: u64,
    pub high_qc_word40: u64,
    _e: [u64; 4],
    pub validators: Validators,
    pub round: u64,
    pub height: u64,
    _f: u64,
    pub key: u8,
    _g: [u64; 24],
    pub address: Address,
}
const _: () = {
    assert!(std::mem::offset_of!(State, committed) == 0x380);
    assert!(std::mem::offset_of!(State, queue) == 0x3c0);
    assert!(std::mem::offset_of!(State, high_qc_round) == 0x750);
    assert!(std::mem::offset_of!(State, high_qc_word40) == 0x760);
    assert!(std::mem::offset_of!(State, validators) == 0x788);
    assert!(std::mem::offset_of!(State, round) == 0xae0);
    assert!(std::mem::offset_of!(State, height) == 0xae8);
    assert!(std::mem::size_of::<Qc>() == 104 && std::mem::offset_of!(Qc, word40) == 0x40);
    assert!(std::mem::size_of::<Tc>() == 144 && std::mem::offset_of!(Tc, round) == 0x88);
    assert!(std::mem::offset_of!(Observed, round) == 0x20);
    assert!(std::mem::offset_of!(State, key) == 0xaf8);
    assert!(std::mem::offset_of!(State, address) == 0xbc0);
    assert!(std::mem::size_of::<Error>() == 72);
    assert!(std::mem::size_of::<ExchangeError>() == 112);
    assert!(std::mem::size_of::<Message>() == 376);
};

/// What the timer keeps of the state between rounds.
pub struct Observed {
    pub round: u64,
    pub height: u64,
    pub committed: u64,
    pub high_qc_round: u64,
    pub jailed: Option<BTreeSet<Address>>,
}
impl Observed {
    #[inline(always)]
    fn new(round: u64, height: u64, validators: &Validators, committed: u64, high_qc_round: u64) -> Self {
        let jailed = validators.jailed(committed).ok().cloned();
        Observed { round, height, committed, high_qc_round, jailed }
    }
}

impl State {
    /// Whether this node proposes the current round.
    #[inline(never)]
    pub fn is_proposer(&self) -> bool {
        match self.validators.proposer(self.round, self.high_qc_word40) {
            Ok(proposer) => proposer == self.address,
            Err(_error) => false,
        }
    }
    /// Whether this node has stake in a round.
    #[inline(never)]
    pub fn is_validator(&self, round: u64) -> bool {
        match self.validators.stakes(round) {
            Ok(stakes) => stakes.contains_key(&{ self.address }),
            Err(_error) => false,
        }
    }
    #[inline(never)]
    pub fn observe(&self) -> Observed {
        Observed::new(self.round, self.height, &self.validators, self.committed, self.high_qc_round)
    }
    /// Encodes actions and queues the bytes for the network. A failure is dropped.
    #[inline(never)]
    pub fn queue_actions(&mut self, actions: &[[u64; 45]]) {
        match encode(actions, now(), &self.key) {
            Ok(bytes) => self.queue.push(Message::Bytes(Arc::new(bytes))),
            Err(_error) => {}
        }
    }
}

/// The derived clone under one name, so that it stays out of line.
#[inline(never)]
fn clone_qc(qc: &Qc) -> Qc {
    qc.clone()
}

/// Local callers. The clones are then never called through a pointer, as in #115.
#[inline(never)]
fn qc_parents(qc: &Qc, extra: &Qc, round: u64, out: &mut Vec<Parent>) {
    out.push(Parent::Qc(clone_qc(qc)));
    if round > 7 {
        out.push(Parent::Qc(clone_qc(extra)))
    }
}
#[inline(never)]
fn tc_parents(tc: &Tc, other: &Tc, round: u64, out: &mut Vec<Parent>) {
    out.push(Parent::Tc { tc: tc.clone(), extra: None });
    if round > 7 {
        out.push(Parent::Tc { tc: other.clone(), extra: None })
    }
}
/// Another user of a drop function, so that it stays out of line.
#[inline(never)]
fn discard<T>(value: T, values: &mut Vec<T>) {
    values.clear();
    drop(value)
}

fn main() {
    black_box(block_copies as fn(_, _, _));
    black_box(State::is_proposer as fn(_) -> _);
    black_box(State::is_validator as fn(_, _) -> _);
    black_box(State::observe as fn(_) -> _);
    black_box(State::queue_actions as fn(_, _));
    black_box(qc_parents as fn(_, _, _, _));
    black_box(tc_parents as fn(_, _, _, _));
    black_box(enqueue as fn(_, _));
    black_box(discard::<Message> as fn(_, _));
    black_box(discard::<ExchangeError> as fn(_, _));
    black_box(discard::<Qc> as fn(_, _));
    black_box(discard::<Parent> as fn(_, _));
    black_box(find::<Address, u64> as fn(_, _) -> _);
    black_box(<BTreeMap<Address, Signature> as Clone>::clone as fn(_) -> _);
    black_box(<VecDeque<(Address, Signature)> as Clone>::clone as fn(_) -> _);
    black_box(<BTreeMap<Address, TimeoutSignature> as Clone>::clone as fn(_) -> _);
    black_box(<VecDeque<(Address, TimeoutSignature)> as Clone>::clone as fn(_) -> _);
    black_box(<BTreeSet<Address> as Clone>::clone as fn(_) -> _);
}

/// Two local callers keep the derived clone of `Block` out of line, as in #115 (callers 0x2e07a00, 0x2e1da10).
#[inline(never)]
fn block_copies(out: &mut Vec<Block>, a: &Block, b: &Block) {
    out.push(a.clone());
    out.push(b.clone());
}

/// 12-byte align-4 timestamp matching `chrono::NaiveDateTime` layout (NonZeroI32 date, u32 secs, u32 nanos).
#[derive(Clone, Copy)]
pub struct Time {
    pub date: std::num::NonZeroI32,
    pub secs: u32,
    pub nanos: u32,
}

/// 304 bytes: `transactions` (0x00, 24 B, align 8), `time` (0x110, 12 B, align 4, declared before
/// `parent`), `parent` (0x18, 248 B, align 8), and `address` (0x11c, 20 B, align 1). Because `time`
/// has alignment 4, `#[repr(Rust)]` places `parent` at 0x18 and `time` at 0x110 while `#[derive(Clone)]`
/// copies `time` before `parent`, matching node #115 0x2e32e60 with 0 differing bytes outside relocations.
#[derive(Clone)]
pub struct Block {
    pub transactions: Vec<Digest>,
    pub time: Time,
    pub parent: Parent,
    pub address: Address,
}
const _: () = {
    assert!(std::mem::size_of::<Time>() == 12 && std::mem::align_of::<Time>() == 4);
    assert!(std::mem::size_of::<Block>() == 304);
    assert!(std::mem::offset_of!(Block, transactions) == 0x0);
    assert!(std::mem::offset_of!(Block, parent) == 0x18);
    assert!(std::mem::offset_of!(Block, time) == 0x110);
    assert!(std::mem::offset_of!(Block, address) == 0x11c);
};
