//! Fields of the two exchange layouts that the block application reads.
use crate::engine::record_part;
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Round(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hardfork { pub version: u64, pub round: u64 }

#[repr(C)]
struct Context { before: [u64; 3], hardfork: Hardfork, height: u64, round: Round }

impl Context {
    fn height(&self) -> u64 { self.height }
}

#[repr(C)]
struct Locus { context: Context }

#[repr(C)]
pub struct Exchange<T> {
    locus: Locus,
    middle: [u8; 0xb00 - 0x38],
    pub timing: T,
    later: [u8; 0x9a],
    chain: u8,
    tail: [u8; 0x10e8 - 0xb9b],
    pub freeze_height: Option<u64>,
}

/// Parts of a block that a layout may time.
#[derive(Clone, Copy)]
#[repr(u32)]
pub enum Part { Begin = 1, Actions, End, Commit }

pub trait Timing {
    fn record(&self, part: Part, start: &mut Instant);
}

/// The compact layout keeps no times.
pub struct Untimed;

impl Timing for Untimed {
    fn record(&self, _: Part, _: &mut Instant) {}
}

#[repr(C)]
pub struct Timed {
    before: [u64; 0xf4],
    parts: Option<Parts>,
    after: [u8; 0xb70 - 0x7a0 - size_of::<Option<Parts>>()],
}

pub enum Times { Ring(Vec<u64>), Tree(Box<u64>, u64) }
pub struct Parts { times: Times, more: [u64; 4] }

impl Timing for Timed {
    fn record(&self, part: Part, start: &mut Instant) {
        if let Some(parts) = &self.parts {
            record_part(parts, part, start)
        }
    }
}

const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Exchange<Untimed>, chain) == 0xb9a);
    assert!(offset_of!(Exchange<Untimed>, freeze_height) == 0x10e8);
    assert!(offset_of!(Exchange<Timed>, chain) == 0x170a);
    assert!(offset_of!(Exchange<Timed>, freeze_height) == 0x1c58);
    assert!(offset_of!(Exchange<Timed>, timing) + offset_of!(Timed, parts) == 0x12a0);
};

impl<T> Exchange<T> {
    pub fn height(&self) -> u64 { self.locus.context.height }

    pub fn round(&self) -> Round { self.locus.context.round }

    pub fn hardfork(&self) -> Hardfork { self.locus.context.hardfork }

    pub fn features_ok(&self) -> bool { self.chain == 3 }

    pub fn is_frozen(&self) -> bool {
        self.freeze_height.is_some_and(|freeze_height| {
            assert!(freeze_height >= self.locus.context.height());
            freeze_height == self.locus.context.height()
        })
    }
}
