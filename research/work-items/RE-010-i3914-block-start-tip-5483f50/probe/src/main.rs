//! Block start of node #115 in its two instantiations: `State::begin_block` (0x2bdf270) and `step_block` (0x5483850).
//! RE-010-i3914 adds State2 and step_block2, the sibling 0x5483f50 with a tip store at +0x1310.
//! Names, padding and the opaque work are ours; offsets come from the target.
use base::{due, BucketGuard, Due, Halt};
use chrono::NaiveDateTime;
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: base::Jemalloc = base::Jemalloc;

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Chain {
    Zero,
    One,
    Two,
    Three,
}

#[repr(C)]
pub struct Head {
    phase: Option<u64>,
    pad0: [u64; 3],
    height: u64,
    round: u64,
    pad1: [u64; 5],
    time: NaiveDateTime,
    previous: NaiveDateTime,
}

#[repr(C)]
pub struct State {
    head: Head,
    pad0: [u8; 0xb9a - 0x78],
    chain: Chain,
    pad1: [u8; 0xe08 - 0xb9b],
    round_a: u64,
    pad2: [u8; 0x118],
    round_b: u64,
    pad3: [u8; 0x39a8 - 0xf30],
    halt: Option<Halt>,
    pad4: [u8; 0x40c0 - 0x39b8],
    schedule: [u64; 9],
    pad5: [u8; 0x4198 - 0x4108],
    guard: BucketGuard,
    tail: [u64; 9],
}

const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(Head, height) == 0x28 && at!(Head, round) == 0x30 && at!(Head, time) == 0x60);
    assert!(at!(State, chain) == 0xb9a && at!(State, round_a) == 0xe08 && at!(State, round_b) == 0xf28);
    assert!(at!(State, halt) == 0x39a8 && at!(State, schedule) == 0x40c0 && at!(State, guard) == 0x4198);
};

impl Head {
    /// The clock moves only forward; height saturates.
    #[inline(always)]
    fn advance(&mut self, time: &NaiveDateTime, round: u64) {
        if *time <= self.time {
        } else {
            self.previous = self.time;
            self.time = *time;
        }
        self.height = self.height.saturating_add(1);
        self.phase = None;
        self.round = round;
    }
}

/// `simulate_panic.rs`: stop at the configured height unless the chain tag is 3.
#[inline(always)]
fn simulate_panic(halt: Option<Halt>, height: u64, chain: &Chain) {
    if let Some(Halt { height: at, on: true }) = halt {
        if height == at && *chain != Chain::Three {
            panic!()
        }
    }
}

#[inline(never)]
fn work_item(state: &mut State, time: &NaiveDateTime, n: u32) {
    black_box((state, time, n));
}

/// Opaque work, repeated so that the closure stays a separate function like the target's 48 KB body.
macro_rules! work {
    ($($a:ident),*) => { work!(@4 $($a),*; 1) };
    (@4 $($a:ident),*; $n:expr) => { work!(@3 $($a),*; $n * 4); work!(@3 $($a),*; $n * 4 + 1); work!(@3 $($a),*; $n * 4 + 2); work!(@3 $($a),*; $n * 4 + 3); };
    (@3 $($a:ident),*; $n:expr) => { work!(@2 $($a),*; $n * 4); work!(@2 $($a),*; $n * 4 + 1); work!(@2 $($a),*; $n * 4 + 2); work!(@2 $($a),*; $n * 4 + 3); };
    (@2 $($a:ident),*; $n:expr) => { work!(@1 $($a),*; $n * 4); work!(@1 $($a),*; $n * 4 + 1); work!(@1 $($a),*; $n * 4 + 2); work!(@1 $($a),*; $n * 4 + 3); };
    (@1 $($a:ident),*; $n:expr) => { work!(@0 $($a),*; $n * 4); work!(@0 $($a),*; $n * 4 + 1); work!(@0 $($a),*; $n * 4 + 2); work!(@0 $($a),*; $n * 4 + 3); };
    (@0 $state:ident, $time:ident, $old:ident, $flag:ident; $n:expr) => {
        work_item($state, $time, $n);
        if $old.gt($time) || $flag { work_item($state, &$old, $n); }
    };
}

macro_rules! begin_block {
    ($state:ident, $time:ident, $round:ident, $flag:ident) => {
        let old = $state.head.time;
        $state.head.advance($time, $round);
        $state.round_a = $round;
        $state.round_b = $round;
        simulate_panic($state.halt, $state.head.height, &$state.chain);
        $state.guard.decide($time, "begin_block", 0.05, 0.05).run(|| { work!($state, $time, old, $flag); });
        $state.head.phase = Some(0);
    };
}

pub struct Outcome {
    words: [u64; 9],
    text: String,
}

fn fired(schedule: &mut [u64; 9], time: NaiveDateTime) -> std::vec::IntoIter<Due> {
    due(schedule, time).into_iter()
}

impl State {
    #[inline(never)]
    pub fn begin_block(&mut self, time: &NaiveDateTime, round: u64, flag: bool) {
        begin_block!(self, time, round, flag);
    }

    #[inline(never)]
    fn apply(&mut self, row: Due) -> Outcome {
        black_box((self, row));
        black_box(Outcome { words: [0; 9], text: String::new() })
    }

    fn run_due(&mut self) -> Vec<Outcome> {
        fired(&mut self.schedule, self.head.time).map(|row| self.apply(row)).collect()
    }
}

pub struct Holder<'a> {
    state: &'a mut State,
}

#[inline(never)]
pub fn step_block(holder: &mut Holder, time: &NaiveDateTime, round: u64, flag: bool) -> Vec<Outcome> {
    let state = &mut *holder.state;
    {
        let flag = flag;
        begin_block!(state, time, round, flag);
    }
    state.run_due()
}

fn main() {
    black_box((State::begin_block as *const (), step_block as *const (), step_block2 as *const ()));
}

#[repr(C)]
pub struct Tip {
    height: u64,
    time: NaiveDateTime,
}

#[repr(C)]
pub struct State2 {
    head: Head,
    pad0: [u8; 0x1310 - 0x78],
    tip: Tip,
    pad0b: [u8; 0x170a - 0x1310 - 0x18],
    chain: Chain,
    pad1: [u8; 0x1978 - 0x170b],
    round_a: u64,
    pad2: [u8; 0x118],
    round_b: u64,
    pad3: [u8; 0x4518 - 0x1aa0],
    halt: Option<Halt>,
    pad4: [u8; 0x4c30 - 0x4528],
    schedule: [u64; 9],
    pad5: [u8; 0x4d08 - 0x4c78],
    guard: BucketGuard,
    tail: [u64; 9],
}

const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(State2, tip) == 0x1310 && at!(State2, chain) == 0x170a && at!(State2, round_a) == 0x1978);
    assert!(at!(State2, round_b) == 0x1a98 && at!(State2, halt) == 0x4518 && at!(State2, schedule) == 0x4c30);
    assert!(at!(State2, guard) == 0x4d08);
};

#[inline(never)]
fn work_item2(state: &mut State2, time: &NaiveDateTime, n: u32) {
    black_box((state, time, n));
}

macro_rules! work2 {
    ($($a:ident),*) => { work2!(@4 $($a),*; 1) };
    (@4 $($a:ident),*; $n:expr) => { work2!(@3 $($a),*; $n * 4); work2!(@3 $($a),*; $n * 4 + 1); work2!(@3 $($a),*; $n * 4 + 2); work2!(@3 $($a),*; $n * 4 + 3); };
    (@3 $($a:ident),*; $n:expr) => { work2!(@2 $($a),*; $n * 4); work2!(@2 $($a),*; $n * 4 + 1); work2!(@2 $($a),*; $n * 4 + 2); work2!(@2 $($a),*; $n * 4 + 3); };
    (@2 $($a:ident),*; $n:expr) => { work2!(@1 $($a),*; $n * 4); work2!(@1 $($a),*; $n * 4 + 1); work2!(@1 $($a),*; $n * 4 + 2); work2!(@1 $($a),*; $n * 4 + 3); };
    (@1 $($a:ident),*; $n:expr) => { work2!(@0 $($a),*; $n * 4); work2!(@0 $($a),*; $n * 4 + 1); work2!(@0 $($a),*; $n * 4 + 2); work2!(@0 $($a),*; $n * 4 + 3); };
    (@0 $state:ident, $time:ident, $old:ident, $flag:ident; $n:expr) => {
        work_item2($state, $time, $n);
        if $old.gt($time) || $flag { work_item2($state, &$old, $n); }
    };
}

impl State2 {
    #[inline(never)]
    fn apply(&mut self, row: Due) -> Outcome {
        black_box((self, row));
        black_box(Outcome { words: [0; 9], text: String::new() })
    }

    fn run_due(&mut self) -> Vec<Outcome> {
        fired(&mut self.schedule, self.head.time).map(|row| self.apply(row)).collect()
    }
}

pub struct Holder2<'a> {
    state: &'a mut State2,
}

#[inline(never)]
pub fn step_block2(holder: &mut Holder2, time: &NaiveDateTime, round: u64, flag: bool) -> Vec<Outcome> {
    let state = &mut *holder.state;
    {
        let flag = flag;
        let old = state.head.time;
        state.head.advance(time, round);
        state.round_a = round;
        state.round_b = round;
        simulate_panic(state.halt, state.head.height, &state.chain);
        state.tip.height = state.head.height;
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        state.tip.time = *time;
        state.guard.decide(time, "begin_block", 0.05, 0.05).run(|| { work2!(state, time, old, flag); });
        state.head.phase = Some(0);
    }
    state.run_due()
}
