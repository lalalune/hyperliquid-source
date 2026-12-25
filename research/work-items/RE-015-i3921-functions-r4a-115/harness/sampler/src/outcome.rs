//! Outcome registry fields read by the settled outcome reply. Offsets are those of the node.
use crate::ActionError;
use indexmap::IndexMap;
use std::{hint::black_box, mem::offset_of};

pub struct SettledInfo {
    pub strings: [String; 5],
    pub optional: Option<String>,
    pub name: String,
    pub rest: [u64; 3],
}
/// 0x90-byte value of a live outcome; the key follows it at +0x98 of the entry.
pub struct Live(pub [u64; 18]);
/// 0xb0-byte value of a settled outcome.
pub struct Record(pub [u64; 22]);

#[repr(C)]
pub struct Outcomes {
    pub a: [u64; 0x90 / 8],
    pub meta: [u64; (0x168 - 0x90) / 8],
    pub live: IndexMap<u64, Live>,
    pub b: [u64; (0x238 - 0x1b0) / 8],
    pub next: u64,
    pub c: [u64; (0x438 - 0x240) / 8],
    pub settled: IndexMap<u64, Record>,
    pub questions: IndexMap<u64, u64>,
    pub d: [u64; (0x1708 - 0x4c8) / 8],
    pub e: [u8; 2],
    pub network: u8,
}
const _: () = {
    assert!(offset_of!(Outcomes, live) == 0x168 && offset_of!(Outcomes, next) == 0x238);
    assert!(offset_of!(Outcomes, settled) == 0x438 && offset_of!(Outcomes, questions) == 0x480);
    assert!(offset_of!(Outcomes, network) == 0x170a && size_of::<SettledInfo>() == 0xc0);
};

impl Outcomes {
    pub fn check_live(&self, outcome: u64) -> Result<(), ActionError> {
        if self.live.contains_key(&outcome) { Ok(()) } else { Err(ActionError::UnknownOutcome) }
    }
    pub fn not_live(&self, outcome: u64) -> Result<(), ActionError> {
        if self.live.contains_key(&outcome) {
            return Err(ActionError::LiveOutcome);
        }
        drop(ActionError::UnknownOutcome);
        Ok(())
    }
    #[inline]
    pub fn check_settled(&self, outcome: u64) -> Result<(), ActionError> {
        if outcome >= self.next {
            return Err(ActionError::UnknownOutcome);
        }
        self.not_live(outcome)
    }
}

#[inline(never)]
pub fn info(outcome: u64, record: &Record, meta: &[u64; 27]) -> Option<SettledInfo> {
    black_box((outcome, record, meta));
    black_box(None).unwrap()
}

/// Further users of the maps, so that their hash and lookup stay out of line.
#[inline(never)]
pub fn more(o: &mut Outcomes, k: u64) -> usize {
    o.live.insert(k, black_box(Live([0; 18])));
    o.settled.insert(k, black_box(Record([0; 22])));
    o.questions.insert(k, black_box(1));
    o.live.get_index_of(&black_box(k)).unwrap_or(1)
        + o.settled.get_index_of(&black_box(k)).unwrap_or(2)
        + o.questions.get_index_of(&black_box(k)).unwrap_or(3)
}

/// Further owners of an error in this unit, so that its release stays out of line.
#[inline(never)]
pub fn refuse(a: ActionError, b: ActionError) {
    black_box(&a);
    black_box(&b);
}
