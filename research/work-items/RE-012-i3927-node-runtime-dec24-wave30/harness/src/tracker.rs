//! Tracker built from the consensus state, as node #115 does at 0x2cbfd10. The types are layout stand-ins.
use base::{Address, Chain};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    hint::black_box,
};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K, V> L1Map<K, V> {
    fn new() -> Self {
        Self::Small(VecDeque::new())
    }
}

/// 56 bytes per round: a map and the addresses seen.
pub struct Round {
    votes: L1Map<u64, [u64; 3]>,
    seen: BTreeSet<Address>,
}
pub struct Since<T> {
    start: u64,
    rows: L1Map<u64, T>,
}
impl<T> Since<T> {
    fn new(start: u64) -> Self {
        Self { start, rows: L1Map::new() }
    }
}
#[repr(C)]
pub struct Clock {
    time: u64,
    first: u64,
    last: u64,
    count: u64,
}
/// The declaration order gives the order of the writes; Rust's own layout gives the offsets of the node.
pub struct Tracker {
    clock: Clock,
    rounds: Since<Round>,
    senders: Since<BTreeSet<Address>>,
    signers: BTreeSet<Address>,
    rate: f64,
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(offset_of!(Tracker, rounds) == 0 && offset_of!(Tracker, senders) == 0x28);
    assert!(offset_of!(Tracker, clock) == 0x50 && offset_of!(Tracker, signers) == 0x70);
    assert!(offset_of!(Tracker, rate) == 0x88 && size_of::<Tracker>() == 0x90);
};

/// The fields of the state that the function reads.
#[repr(C)]
pub struct State {
    a: [u64; 3],
    time: u64,
    round: u64,
    b: [u8; 0xb9a - 0x28],
    chain: Chain,
    c: [u8; 0xd88 - 0xb9b],
    signer: [u64; 16],
}

/// Snapshot of the state's rounds (0xb0 bytes), made by 0x2af6580 and released by 0x2ca03a0 in the node.
#[repr(C)]
pub struct View {
    senders: Vec<(u64, BTreeSet<Address>)>,
    rounds: Vec<(u64, Round)>,
    x: [u64; 12],
    last: u64,
    y: [u64; 3],
}
impl Drop for View {
    #[inline(never)]
    fn drop(&mut self) {
        opaque();
    }
}

/// Opaque work that may unwind.
#[inline(never)]
fn opaque() {
    if black_box(3) == 1 {
        panic!();
    }
}

#[inline(never)]
pub fn view(state: &Box<State>, from: Option<(u64, u64)>, who: Option<Address>) -> View {
    black_box((state, from, who));
    opaque();
    View { senders: black_box(vec![]), rounds: black_box(vec![]), x: [0; 12], last: 0, y: [0; 3] }
}

impl Since<BTreeSet<Address>> {
    #[inline(never)]
    pub fn add_senders(&mut self, rows: &[(u64, BTreeSet<Address>)]) {
        black_box((&mut *self, rows));
        opaque();
    }
}
impl Since<Round> {
    #[inline(never)]
    pub fn add_rounds(&mut self, rows: &[(u64, Round)]) {
        black_box((&mut *self, rows));
        opaque();
    }
}

fn signer(validator: &Address, table: &[u64; 16]) -> Address {
    black_box((validator, table));
    opaque();
    *validator
}

trait Signers {
    fn signers(self, table: &[u64; 16]) -> BTreeSet<Address>;
}
impl Signers for Chain {
    fn signers(self, table: &[u64; 16]) -> BTreeSet<Address> {
        self.validators().iter().map(|v| signer(v, table)).collect()
    }
}

impl Tracker {
    #[inline(never)]
    pub fn new(state: &Box<State>) -> Self {
        let round = state.round;
        let mut t = Self {
            clock: Clock { time: state.time, first: round, last: round, count: 0 },
            senders: Since::new(round),
            rounds: Since::new(round),
            signers: state.chain.signers(&state.signer).into_iter().collect(),
            rate: match state.chain {
                Chain::A => 0.6,
                Chain::B => 0.0,
                Chain::C => 0.001,
                Chain::Local => 0.6,
            },
        };
        let view = view(state, None, None);
        mode::mode();
        t.senders.add_senders(&view.senders);
        t.rounds.add_rounds(&view.rounds);
        if view.last >= t.clock.last {
            t.clock.last = view.last;
        }
        t
    }
}
