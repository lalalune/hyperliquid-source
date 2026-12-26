// Compile-only Linux #115 projection. Unresolved functions are ABI hypotheses.
#![allow(dead_code, unused_must_use, improper_ctypes)]
use std::{
    collections::{BTreeMap, VecDeque},
    mem::{offset_of, size_of},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::*},
    },
};
include!("alloc.rs");
type Digest = [u8; 32];
type Stamp = (u64, u64);
#[repr(C)]
struct Clock(u64, u32);
#[repr(C)]
struct State<const EXTRA: usize> {
    head: [u8; 24],
    time: Stamp,
    height: u64,
    round: u64,
    extra: [u8; EXTRA],
    timing_pad: [u8; 0x12a0 - 0xb70 - 0x38],
    timing: u64,
    middle: [u8; 0xb9a - 0x738],
    feature: u8,
    trailing: [u8; 0x10e8 - 0xb9b],
    freeze: Option<u64>,
}
enum Mode {
    Empty,
    Mark(u64),
    Replay,
}
enum History {
    Small(VecDeque<(u64, Digest)>),
    Large(BTreeMap<u64, Digest>),
}
#[repr(C)]
struct Engine<const N: usize> {
    mode: Mode,
    watermark: Option<u64>,
    prefix: [u8; 0x260],
    recorder: [u8; 0x160],
    raw: History,
    linked: History,
    gap: [u8; 0x30],
    state: Box<State<N>>,
    counter: Arc<AtomicU64>,
}
#[repr(C)]
struct Row {
    prefix: Digest,
    ptr: usize,
}
#[repr(C)]
struct Header {
    rows: Vec<Row>,
    round: u64,
    parent: u64,
    time: Stamp,
    clock: Clock,
}
#[repr(C)]
struct Input<'a> {
    payloads: Vec<Option<Vec<u8>>>,
    header: &'a Header,
}
#[repr(C)]
struct Prepared {
    data: usize,
    payload: Vec<u8>,
}
#[repr(C)]
struct Indexed {
    index: u64,
    prefix: Digest,
}
#[repr(C)]
struct Element([u64; 8]);
impl Drop for Element {
    fn drop(&mut self) {
        unsafe { release_element(self) }
    }
}
#[repr(C)]
struct Value {
    prefix: Digest,
    rows: Vec<Element>,
}
#[repr(C)]
struct Merged {
    key: u64,
    value: Value,
}
enum Actions {
    Small(VecDeque<(u64, Value)>),
    Large(BTreeMap<u64, Value>),
}
#[repr(C)]
struct Quorum {
    height: u64,
    unknown: [u8; 64],
    digest: Digest,
}
#[repr(C)]
struct End {
    prefix: Vec<u8>,
    raws: Vec<Quorum>,
    digests: Vec<Quorum>,
}
#[repr(C)]
struct Output {
    begin: Vec<u8>,
    summary: Vec<u8>,
    end: End,
    post: [u64; 16],
    changed: bool,
}
unsafe extern "Rust" {
    fn monotonic(source: u32) -> Clock;
    fn tls_depth() -> *mut u64;
    fn begin(state: *mut (), clock: &Clock, round: u64, replay: bool) -> Vec<u8>;
    fn begin_wide(state: *mut (), clock: &Clock, round: u64, replay: bool) -> Vec<u8>;
    fn apply_actions(state: *mut (), rows: Vec<Prepared>) -> Vec<[u64; 3]>;
    fn apply_actions_wide(state: *mut (), rows: Vec<Prepared>) -> Vec<[u64; 3]>;
    fn zip_results(indexed: Vec<Indexed>, results: Vec<[u64; 3]>) -> Vec<Option<Merged>>;
    fn insert(actions: &mut Actions, key: u64, value: Value) -> Option<Value>;
    fn release_element(elem: &mut Element);
    fn after_actions(actions: (Drain, &&Header)) -> Vec<u8>;
    fn end_block(state: *mut (), replay: bool) -> End;
    fn end_block_wide(state: *mut (), replay: bool) -> End;
    fn timing(slot: &mut u64, stage: u32, start: &Clock);
    fn init_raw();
    fn init_log();
    static RAW_ONCE: std::sync::Once;
    static LOG_ONCE: std::sync::Once;
    fn utc_now() -> Clock;
    fn warn(when: Clock, format: &str, message: &str, heights: &[u64]);
    fn record(recorder: &mut [u8; 0x160], when: Clock, digest: (Digest, u64));
    fn binary_search(q: &VecDeque<(u64, Digest)>, key: &u64) -> Result<usize, usize>;
    fn save_bad(state: *mut (), evm: &str, file: &str, flag: bool) -> Vec<u8>;
    fn save_bad_wide(state: *mut (), evm: &str, file: &str, flag: bool) -> Vec<u8>;
    fn split_raw(h: &mut History, key: &u64) -> History;
    fn split_digest(h: &mut History, key: &u64) -> History;
    fn post(engine: *mut ()) -> [u64; 16];
    fn post_wide(engine: *mut ()) -> [u64; 16];
}
fn bump(add: bool) {
    unsafe {
        let v = tls_depth().read();
        tls_depth().write(if add {
            v.saturating_add(1)
        } else {
            v.saturating_sub(1)
        });
    }
}
enum Drain {
    Small(std::collections::vec_deque::IntoIter<(u64, Value)>),
    Large(std::collections::btree_map::IntoIter<u64, Value>),
}
struct Guard(bool);
impl Drop for Guard {
    fn drop(&mut self) {
        if self.0 {
            bump(false)
        }
    }
}
impl<const N: usize> Engine<N> {
    #[inline(always)]
    fn sample(&mut self, stage: u32, start: &Clock) {
        if N != 0 && self.state.timing != 0x8000_0000_0000_0001 {
            unsafe { timing(&mut self.state.timing, stage, start) }
        }
    }
    #[inline(always)]
    fn block(&mut self, input: Input) -> Output {
        let start = unsafe { monotonic(1) };
        let h = input.header;
        let frozen = self.state.freeze;
        if let Some(at) = frozen {
            assert!(at >= self.state.height);
            assert!(at != self.state.height);
        }
        assert!(h.round > h.parent);
        assert_eq!(self.state.round, h.parent);
        assert_eq!(self.state.time, h.time);
        assert_eq!(h.rows.len(), input.payloads.len());
        assert!(self.state.feature == 3);
        let guard = Guard(!matches!(self.mode, Mode::Replay));
        if guard.0 {
            bump(true)
        }
        let first = unsafe {
            (if N == 0 { begin } else { begin_wide })(
                (&mut self.state as *mut Box<State<N>>).cast(),
                &h.clock,
                h.round,
                matches!(self.mode, Mode::Replay),
            )
        };
        self.sample(1, &start);
        let mut prepared = Vec::with_capacity(h.rows.len());
        let mut indexed = Vec::with_capacity(h.rows.len());
        for (index, (row, payload)) in h.rows.iter().zip(input.payloads).enumerate() {
            let Some(payload) = payload else { break };
            indexed.push(Indexed {
                prefix: row.prefix,
                index: index as u64,
            });
            prepared.push(Prepared {
                data: row.ptr.wrapping_add(16),
                payload,
            });
        }
        let results = unsafe {
            (if N == 0 {
                apply_actions
            } else {
                apply_actions_wide
            })((&mut self.state as *mut Box<State<N>>).cast(), prepared)
        };
        self.sample(2, &start);
        let mut actions = Actions::Small(VecDeque::new());
        for item in unsafe { zip_results(indexed, results) } {
            let Some(item) = item else { break };
            drop(unsafe { insert(&mut actions, item.key, item.value) });
        }
        let drain = match actions {
            Actions::Small(rows) => Drain::Small(rows.into_iter()),
            Actions::Large(tree) => Drain::Large(tree.into_iter()),
        };
        let summary = unsafe { after_actions((drain, &h)) };
        let end = unsafe {
            (if N == 0 { end_block } else { end_block_wide })(
                (&mut self.state as *mut Box<State<N>>).cast(),
                matches!(self.mode, Mode::Replay),
            )
        };
        drop(guard);
        self.sample(3, &start);
        let height = self.state.height;
        if matches!(self.mode, Mode::Replay) {
            self.counter.fetch_add(1, Relaxed);
            assert_eq!(height, self.counter.load(Relaxed));
        } else {
            if !end.raws.is_empty() {
                unsafe { RAW_ONCE.call_once(|| init_raw()) }
                let high = end.raws.iter().map(|r| r.height).max().unwrap();
                if !matches!(self.mode,Mode::Mark(v) if v>=high) {
                    self.mode = Mode::Mark(high)
                }
            }
            if !end.digests.is_empty() {
                let heights: Vec<u64> = end.digests.iter().map(|q| q.height).collect();
                unsafe {
                    LOG_ONCE.call_once(|| init_log());
                    warn(
                        utc_now(),
                        "%Y-%m-%dT%H:%M:%S%.3fZ",
                        "new abci digests reached quorum",
                        &heights,
                    )
                }
                let high = end.digests.iter().map(|r| r.height).max().unwrap();
                self.watermark = Some(self.watermark.unwrap_or(0).max(high));
                for q in &end.digests {
                    unsafe { record(&mut self.recorder, utc_now(), (q.digest, q.height)) }
                }
                drop(heights);
                let _ = self.counter.load(Relaxed);
                let height = self.state.height;
                for q in &end.digests {
                    let local = match &self.linked {
                        History::Small(v) => {
                            unsafe { binary_search(v, &q.height) }.ok().map(|i| &v[i].1)
                        }
                        History::Large(m) => m.get(&q.height),
                    };
                    if let Some(d) = local
                        && d != &q.digest
                    {
                        drop(unsafe {
                            (if N == 0 { save_bad } else { save_bad_wide })(
                                (&mut self.state as *mut Box<State<N>>).cast(),
                                "/tmp/evm_db_bad_abci_digest",
                                "/tmp/abci_state_bad_abci_digest.rmp",
                                true,
                            )
                        });
                        panic!(
                            "quorum mismatch {} {:?} {:?} {}",
                            q.height, d, q.digest, height
                        )
                    }
                }
            } else {
                let _ = self.counter.load(Relaxed);
                let _ = self.state.height;
            }
            if let Mode::Mark(at) = self.mode {
                self.raw = unsafe { split_raw(&mut self.raw, &at.saturating_add(1)) }
            }
            if let Some(at) = self.watermark {
                self.linked = unsafe { split_digest(&mut self.linked, &at.saturating_add(1)) }
            }
        }
        let payload =
            unsafe { (if N == 0 { post } else { post_wide })((self as *mut Self).cast()) };
        let changed = frozen != self.state.freeze;
        self.sample(4, &start);
        Output {
            begin: first,
            summary,
            end,
            post: payload,
            changed,
        }
    }
}
#[unsafe(no_mangle)]
pub fn compact(e: &mut Engine<0>, x: Input) -> Output {
    e.block(x)
}
#[unsafe(no_mangle)]
pub fn expanded(e: &mut Engine<0xb70>, x: Input) -> Output {
    e.block(x)
}
const _: () = {
    assert!(size_of::<Option<Merged>>() == 64 && size_of::<Option<Vec<u8>>>() == 24);
    assert!(offset_of!(Header, round) == 24 && offset_of!(Header, clock) == 56);
    assert!(offset_of!(State<0>, height) == 40 && offset_of!(State<0>, time) == 24);
    assert!(size_of::<Prepared>() == 32 && size_of::<Indexed>() == 40 && size_of::<Row>() == 40);
    assert!(offset_of!(Quorum, digest) == 72 && offset_of!(Indexed, prefix) == 8);
    assert!(offset_of!(Output, end) == 48 && offset_of!(Output, post) == 120);
    assert!(offset_of!(Engine<0>, state) == 0x450 && offset_of!(Engine<0>, counter) == 0x458);
    assert!(offset_of!(Engine<0>, raw) == 0x3e0 && offset_of!(Engine<0>, linked) == 0x400);
    assert!(offset_of!(State<0>, feature) == 0xb9a && offset_of!(State<0>, freeze) == 0x10e8);
    assert!(offset_of!(State<0xb70>, timing) == 0x12a0);
    assert!(
        offset_of!(State<0xb70>, feature) == 0x170a && offset_of!(State<0xb70>, freeze) == 0x1c58
    );
    assert!(size_of::<Input>() == 32 && size_of::<Quorum>() == 104 && size_of::<Merged>() == 64);
    assert!(size_of::<Output>() == 256 && offset_of!(Output, changed) == 248);
};
