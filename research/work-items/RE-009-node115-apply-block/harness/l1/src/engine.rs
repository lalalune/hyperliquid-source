//! The engine: guards, begin, actions, end, quorums of state digests, and the commit.
use crate::{exchange::{Exchange, Hardfork, Part, Parts, Round, Timing}, reply::{Bundle, Outcome}};
use apply_base::{build_mode, Records, blocking::run_maybe_blocking, depth::scope::BlockScope, l1_map::L1Map, shared::SharedHeight, warn_heights, zip_equal::zip_equal};
use chrono::{NaiveDateTime, Utc};
use std::{fmt, sync::Arc, time::Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Digest(pub [u8; 32]);

unsafe extern "Rust" {
    fn digest_text(digest: &Digest, f: &mut fmt::Formatter<'_>) -> fmt::Result;
    fn agreed_text(agreed: &Agreed, f: &mut fmt::Formatter<'_>) -> fmt::Result;
    fn begin_ext(exchange: *mut u8, time: &NaiveDateTime, round: u64, replay: bool) -> Vec<Receipt>;
    fn run_ext(exchange: *mut u8, groups: Vec<Group<'_>>) -> Vec<Vec<Outcome>>;
    fn end_ext(exchange: *mut u8, replay: bool) -> Ended;
    fn save_ext(exchange: *const u8, db: &str, state: &str) -> Checkpoint;
    fn commit_ext(engine: *mut u8) -> Option<Saved>;
    fn publish_ext(saved: &Saved);
}

/// The block start of the node reaches most of this crate. rustc stops its search for call cycles
/// at one function with more than sixteen sets of generic arguments, and then inlines no function
/// of the same crate into a caller before LLVM. This stand-in reaches that limit too.
mod reach {
    fn kind<const N: usize>() -> usize { N }
    macro_rules! kinds { ($($n:literal)*) => { 0 $(+ kind::<$n>())* }; }
    pub fn kinds() -> usize { kinds!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24) }
}

// Out-of-line parts of the engine. Only their signatures are modeled, one body serves both layouts.
#[inline(never)]
fn begin_any(exchange: *mut u8, time: &NaiveDateTime, round: u64, replay: bool) -> Vec<Receipt> {
    let _ = reach::kinds();
    unsafe { begin_ext(exchange, time, round, replay) }
}
#[inline(never)]
fn run_any(exchange: *mut u8, groups: Vec<Group<'_>>) -> Vec<Vec<Outcome>> {
    unsafe { run_ext(exchange, groups) }
}
#[inline(never)]
fn end_any(exchange: *mut u8, replay: bool) -> Ended {
    unsafe { end_ext(exchange, replay) }
}
#[inline(never)]
fn save_any(exchange: *const u8, db: &str, state: &str) -> Checkpoint {
    unsafe { save_ext(exchange, db, state) }
}
#[inline(never)]
fn commit_any(engine: *mut u8) -> Option<Saved> {
    let saved = unsafe { commit_ext(engine) }?;
    unsafe { publish_ext(&saved) };
    Some(saved)
}
fn begin<T>(exchange: &mut Box<Exchange<T>>, time: &NaiveDateTime, round: u64, replay: bool) -> Vec<Receipt> {
    begin_any((exchange as *mut Box<Exchange<T>>).cast(), time, round, replay)
}
fn run<T>(exchange: &mut Box<Exchange<T>>, groups: Vec<Group<'_>>) -> Vec<Vec<Outcome>> {
    run_any((exchange as *mut Box<Exchange<T>>).cast(), groups)
}
fn end<T>(exchange: &mut Box<Exchange<T>>, replay: bool) -> Ended {
    end_any((exchange as *mut Box<Exchange<T>>).cast(), replay)
}
fn save<T>(exchange: &Box<Exchange<T>>, db: &str, state: &str) -> Checkpoint {
    save_any((exchange as *const Box<Exchange<T>>).cast(), db, state)
}
fn commit<T>(engine: &mut Engine<T>) -> Option<Saved> {
    commit_any((engine as *mut Engine<T>).cast())
}

unsafe extern "Rust" {
    fn record_ext(parts: &Parts, part: Part, start: &mut Instant);
}

#[inline(never)]
pub(crate) fn record_part(parts: &Parts, part: Part, start: &mut Instant) {
    unsafe { record_ext(parts, part, start) }
}

/// Directory of a checkpoint and its height.
pub struct Checkpoint { pub path: String, pub height: u64 }

impl fmt::Display for Digest {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { unsafe { digest_text(self, f) } }
}

/// Digest that both kinds of signers agreed on, with their signatures.
pub struct Agreed {
    pub first: L1Map<[u8; 32], [u64; 9]>,
    pub second: L1Map<[u8; 20], [u64; 9]>,
    pub digest: Digest,
}

impl fmt::Display for Agreed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { unsafe { agreed_text(self, f) } }
}

pub struct Receipt { pub outcome: Outcome, pub action: Vec<String>, pub rest: [u64; 34] }
pub struct Action { pub body: Body, pub signature: [u64; 9] }
/// What a user may ask for. Stand-in: the drop glue of the real enum is a
/// large function of its own that may unwind.
pub enum Body {
    Texts(Vec<Option<String>>),
    Names(Vec<String>),
    Pairs(Vec<(String, String)>),
    Maps(Vec<(u64, Vec<String>)>),
    Dynamic(Box<dyn Send>),
    Shared(Arc<dyn Send + Sync>, Vec<u8>),
    Nested(Box<Vec<Vec<String>>>),
    Tree(std::collections::BTreeMap<u64, String>),
    Trees(Vec<std::collections::BTreeMap<String, String>>),
    Nothing,
}
pub struct Signed(pub Vec<Action>);
#[derive(Debug)]
pub struct Batch { pub hash: Digest, pub text: String }

/// A batch and its recovered signers' actions.
pub type Group<'a> = (&'a Batch, Signed);

#[repr(C)]
#[derive(Debug)]
pub struct Block {
    pub batches: Vec<(Digest, Arc<Batch>)>,
    pub round: u64,
    pub parent_round: Round,
    pub hardfork: Hardfork,
    pub time: NaiveDateTime,
}

#[repr(C)]
pub struct Input<'a> {
    pub signed: Vec<Signed>,
    pub block: &'a Block,
}

#[repr(C)]
pub struct Ended {
    pub events: Vec<Receipt>,
    pub states: Vec<(u64, Agreed)>,
    pub linked: Vec<(u64, Agreed)>,
}

#[repr(C)]
pub struct Saved { pub bytes: Vec<u8>, pub file: String, pub meta: u64, pub height: u64, pub linked: Digest, pub raw: Digest }

#[repr(C)]
pub struct Applied {
    pub receipts: Vec<Receipt>,
    pub replies: Vec<Bundle>,
    pub ended: Ended,
    pub saved: Option<Saved>,
    pub freeze_changed: bool,
}

/// Heights up to which a quorum was seen, or the replay of an old block.
#[repr(C)]
pub struct Pair { pub state: Mode, pub linked: Option<u64> }
pub enum Mode { Live(Option<u64>), Replay }

pub struct Agreement { pub digest: Digest, pub height: u64 }

#[repr(C)]
pub struct Engine<T> {
    pub mode: Pair,
    context: [u64; 0x4c],
    pub quorums: Records<Agreement>,
    pub states: L1Map<u64, [u8; 32]>,
    pub linked: L1Map<u64, Digest>,
    rest: [u64; 6],
    pub state: Box<Exchange<T>>,
    pub shared: Arc<SharedHeight>,
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Pair>() == 0x20);
    assert!(offset_of!(Engine<()>, quorums) == 0x280);
    assert!(offset_of!(Engine<()>, states) == 0x3e0);
    assert!(offset_of!(Engine<()>, linked) == 0x400);
    assert!(offset_of!(Engine<()>, state) == 0x450);
    assert!(offset_of!(Engine<()>, shared) == 0x458);
    assert!(offset_of!(Block, round) == 0x18);
    assert!(offset_of!(Block, time) == 0x38);
    assert!(size_of::<(u64, Agreed)>() == 0x68);
    assert!(size_of::<Ended>() == 0x48);
    assert!(size_of::<Option<Saved>>() == 0x80);
    assert!(size_of::<Group>() == 0x20);
    assert!(size_of::<Receipt>() == 0x168);
};

const BAD_DB: &str = "/tmp/evm_db_bad_abci_digest";
const BAD_STATE: &str = "/tmp/abci_state_bad_abci_digest.rmp";



/// Marks the path to the mismatch report as rarely taken, as a call of a cold log helper would.
#[cold]
fn cold() {}

/// Save the exchange where someone can look at it.
fn save_to<T, P: AsRef<str>>(exchange: &Box<Exchange<T>>, db: P, state: &str) -> Checkpoint {
    run_maybe_blocking(|| save(exchange, db.as_ref(), state), 1)
}

macro_rules! mismatch {
    ($s:ident, $height:ident, $computed:ident, $agreed:ident, $at:ident) => {{
        cold();
        save_to(&$s.state, BAD_DB, BAD_STATE);
        panic!("computed abci digest at height={} {} does not match quorum value {}. Saved state at height={} to {BAD_STATE} and checkpoint to {BAD_DB}", $height, $computed, $agreed, $at);
    }};
}

impl<T: Timing> Engine<T> {
    /// Apply a block whose parent is the current state.
    pub(crate) fn apply_block(&mut self, input: Input<'_>) -> Applied {
        let mut start = Instant::now();
        let time;
        let Input { signed, block } = input;
        time = block.time;
        let round = block.round;
        let parent_round = block.parent_round;
        let hardfork = block.hardfork;
        let round = Round(round);
        let freeze_height = self.state.freeze_height;
        assert!(!self.state.is_frozen());
        assert!(round > parent_round);
        assert_eq!(self.state.round(), parent_round);
        assert_eq!(self.state.hardfork(), hardfork);
        assert_eq!(block.batches.len(), signed.len());
        {
            let features_ok = self.state.features_ok();
            assert!(features_ok);
        }

        let scope = if matches!(self.mode.state, Mode::Replay) { None } else { Some(BlockScope::enter()) };
        let replay = matches!(self.mode.state, Mode::Replay);
        let receipts = begin(&mut self.state, &time, round.0, replay);
        self.state.timing.record(Part::Begin, &mut start);

        let mut groups = Vec::with_capacity(block.batches.len());
        let mut hashes = Vec::with_capacity(block.batches.len());
        let mut outcomes = L1Map::new();
        for (index, ((hash, batch), signed)) in block.batches.iter().zip(signed).enumerate() {
            hashes.push((index, *hash));
            groups.push((&**batch, signed));
        }
        let results = run(&mut self.state, groups);
        self.state.timing.record(Part::Actions, &mut start);
        for ((index, hash), result) in zip_equal(hashes, results) {
            outcomes.insert(index, (hash.0, result));
        }
        let replies = outcomes
            .into_iter()
            .enumerate()
            .map(|(i, (index, bundle))| {
                debug_assert!(index == i && block.batches[i].0.0 == bundle.0, "{block:?}");
                bundle
            })
            .collect();

        let replay = matches!(self.mode.state, Mode::Replay);
        let ended = end(&mut self.state, replay);
        drop(scope);
        self.state.timing.record(Part::End, &mut start);

        // Follow the heights at which quorums agreed, compare their digests, and commit the state.
        #[allow(clippy::redundant_closure_call)]
        let saved = (|| {
            let height = self.state.height();
            match &mut self.mode {
                Pair { state: Mode::Replay, .. } => {
                    self.shared.advance();
                    assert_eq!(height, self.shared.get());
                }
                Pair { state: Mode::Live(states), linked } => {
                    if !ended.states.is_empty() {
                        build_mode();
                        *states = (*states).max(ended.states.iter().map(|(height, _)| *height).max());
                    }
                    if !ended.linked.is_empty() {
                        let heights: Vec<u64> = ended.linked.iter().map(|(height, _)| *height).collect();
                        warn_heights!(heights, "new abci digests reached quorum");
                        let quorums = ended.linked.iter();
                        *linked = (*linked).max(quorums.clone().map(|(height, _)| *height).max());
                        for (height, agreed) in quorums {
                            self.quorums.push(&Utc::now(), &Agreement { digest: agreed.digest, height: *height });
                        }
                    }
                    let _shared = self.shared.get();
                    let quorums: &[(u64, Agreed)] = &ended.linked;
                    let state_height = self.state.height();
                    for quorum in quorums {
                        let height;
                        let agreed = &quorum.1;
                        if let Some(found) = self.linked.get(&quorum.0) {
                            let computed = *found;
                            if *found != agreed.digest {
                                height = &quorum.0;
                                mismatch!(self, height, computed, agreed, state_height)
                            }
                        }
                    }
                    if let Some(height) = *states {
                        let after = height.saturating_add(1);
                        self.states = self.states.split_off(&after);
                    }
                    if let Some(height) = *linked {
                        let after = height.saturating_add(1);
                        self.linked = self.linked.split_off(&after);
                    }
                }
            }
            commit(self)
        })();
        let freeze_changed = freeze_height != self.state.freeze_height;
        self.state.timing.record(Part::Commit, &mut start);
        Applied { receipts, replies, ended, saved, freeze_changed }
    }
}
