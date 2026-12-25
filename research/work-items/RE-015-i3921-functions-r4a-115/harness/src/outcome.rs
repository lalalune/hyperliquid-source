//! Settled outcome reply by outcome id (node 0x297bcb0).
use sampler::outcome::{Outcomes, SettledInfo, info};

/// 0xc0 bytes of the settled outcome and the question it belongs to.
#[repr(C)]
pub struct Settled {
    pub info: SettledInfo,
    pub question: Option<u64>,
}
/// Reply: the id, and the outcome unless only the database is to be used.
#[repr(C)]
pub struct SettledReply {
    pub settled: Option<Settled>,
    pub outcome: u64,
}

#[inline(always)]
fn settled_info(outcome: u64, chain: &Outcomes) -> Option<SettledInfo> {
    let record = chain.settled.get(&outcome)?;
    info(outcome, record, &chain.meta)
}
#[inline(always)]
fn question(outcome: u64, chain: &Outcomes) -> Option<u64> {
    chain.questions.get(&outcome).copied()
}
#[inline(never)]
fn settled(outcome: u64, only_use_db: bool, chain: &Outcomes) -> Option<SettledReply> {
    chain.check_settled(outcome).ok()?;
    if outcome <= 2 && chain.network == 2 {
        return None;
    }
    if only_use_db {
        return Some(SettledReply { settled: None, outcome });
    }
    let settled = settled_info(outcome, chain).into_iter().map(|info| Settled { question: question(outcome, chain), info }).next();
    Some(SettledReply { settled, outcome })
}
#[inline(never)]
pub fn keep_settled(outcome: u64, only_use_db: bool, chain: &Outcomes) -> Option<SettledReply> {
    std::hint::black_box(settled(std::hint::black_box(outcome), only_use_db, chain))
}
/// Further owners of an error in this unit, so that its release stays out of line.
#[inline(never)]
pub fn refuse(a: sampler::ActionError, b: sampler::ActionError) {
    std::hint::black_box(&a);
    std::hint::black_box(&b);
}

/// Further users of the maps, so that their hash and lookup stay out of line.
#[inline(never)]
pub fn more(o: &mut Outcomes, k: u64) -> usize {
    o.settled.insert(k, std::hint::black_box(sampler::outcome::Record([0; 22])));
    o.questions.insert(k, std::hint::black_box(1));
    o.settled.get_index_of(&std::hint::black_box(k)).unwrap_or(2) + o.questions.get_index_of(&std::hint::black_box(k)).unwrap_or(3)
}

/// Another owner of the reply in this unit, so that its release stays out of line.
#[inline(never)]
pub fn hold(a: SettledInfo, b: SettledInfo) {
    std::hint::black_box(&a);
    std::hint::black_box(&b);
}
