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
    before_clock: [u8; 0x28],
    stored: Clock,
    extra: [u8; EXTRA],
    timing_pad: [u8; 0x12a0 - 0xb70 - 0x70],
    timing: u64,
    middle: [u8; 0xb9a - 0x738],
    feature: u8,
    trailing: [u8; 0x10e8 - 0xb9b],
    freeze: Option<u64>,
    before_queue: [u8; 0x40c0 - 0x10f8],
    queue: [u64; 4],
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
    recorder: Recorder,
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
struct Output<R> {
    begin: Vec<R>,
    summary: Vec<u8>,
    end: End,
    post: [u64; 16],
    changed: bool,
}
#[repr(C)]
struct Save<'a> {
    state: *mut (),
    evm: &'a &'a str,
    file: &'a str,
}
unsafe extern "Rust" {
    fn monotonic(source: u32) -> Clock;
    fn tls_depth() -> *mut u64;
    fn begin(state: *mut (), clock: &Clock, round: u64, replay: bool) -> Vec<Receipt>;
    fn begin_wide(state: *mut (), clock: &Clock, round: u64, replay: bool) -> Vec<Receipt>;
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
    fn record(recorder: &mut Recorder, when: Clock, digest: (Digest, u64));
    fn binary_search(q: &VecDeque<(u64, Digest)>, key: &u64) -> Result<usize, usize>;
    fn save_bad(request: Save<'_>, flag: bool) -> Vec<u8>;
    fn save_bad_wide(request: Save<'_>, flag: bool) -> Vec<u8>;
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
    fn block<const CATCH: bool>(&mut self, input: Input) -> Output<Receipt> {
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
        let first = if CATCH {
            let state = (&mut *self.state as *mut State<N>).cast();
            unsafe { start_catchup(state, &h.clock, h.round, matches!(self.mode, Mode::Replay)) };
            let cutoff = Clock(self.state.stored.0, self.state.stored.1);
            let pending_rows = unsafe { pending(&mut self.state.queue, &cutoff) };
            unsafe { receipts((pending_rows.into_iter(), state)) }
        } else {
            unsafe {
                (if N == 0 { begin } else { begin_wide })(
                    (&mut self.state as *mut Box<State<N>>).cast(),
                    &h.clock,
                    h.round,
                    matches!(self.mode, Mode::Replay),
                )
            }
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
            (if CATCH {
                apply_catchup
            } else if N == 0 {
                apply_actions
            } else {
                apply_actions_wide
            })((&mut self.state as *mut Box<State<N>>).cast(), prepared)
        };
        self.sample(2, &start);
        let mut actions = Actions::Small(VecDeque::new());
        for item in unsafe { (if CATCH { join_catchup } else { zip_results })(indexed, results) } {
            let Some(item) = item else { break };
            drop(if CATCH {
                actions.put(item.key, item.value)
            } else {
                unsafe { insert(&mut actions, item.key, item.value) }
            });
        }
        let drain = match actions {
            Actions::Small(rows) => Drain::Small(rows.into_iter()),
            Actions::Large(tree) => Drain::Large(tree.into_iter()),
        };
        let summary = unsafe { (if CATCH { finish_catchup } else { after_actions })((drain, &h)) };
        let end = unsafe {
            (if CATCH {
                end_catchup
            } else if N == 0 {
                end_block
            } else {
                end_block_wide
            })(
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
                    if CATCH {
                        self.recorder
                            .publish(unsafe { utc_now() }, (q.digest, q.height))
                    } else {
                        unsafe { record(&mut self.recorder, utc_now(), (q.digest, q.height)) }
                    }
                }
                drop(heights);
                let _ = self.counter.load(Relaxed);
                let height = self.state.height;
                for q in &end.digests {
                    let local = match &self.linked {
                        History::Small(v) => unsafe {
                            (if CATCH { query_catchup } else { binary_search })(v, &q.height)
                        }
                        .ok()
                        .map(|i| &v[i].1),
                        History::Large(m) => m.get(&q.height),
                    };
                    if let Some(d) = local
                        && d != &q.digest
                    {
                        drop(unsafe {
                            (if CATCH {
                                save_catchup
                            } else if N == 0 {
                                save_bad
                            } else {
                                save_bad_wide
                            })(
                                Save {
                                    state: (&mut self.state as *mut Box<State<N>>).cast(),
                                    evm: &"/tmp/evm_db_bad_abci_digest",
                                    file: "/tmp/abci_state_bad_abci_digest.rmp",
                                },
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
                self.raw = unsafe {
                    (if CATCH { prune_raw } else { split_raw })(
                        &mut self.raw,
                        &at.saturating_add(1),
                    )
                }
            }
            if let Some(at) = self.watermark {
                self.linked = unsafe {
                    (if CATCH { prune_digest } else { split_digest })(
                        &mut self.linked,
                        &at.saturating_add(1),
                    )
                }
            }
        }
        let payload = unsafe {
            (if CATCH {
                select_catchup
            } else if N == 0 {
                post
            } else {
                post_wide
            })((self as *mut Self).cast())
        };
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
pub fn compact(e: &mut Engine<0>, x: Input) -> Output<Receipt> {
    e.block::<false>(x)
}
#[unsafe(no_mangle)]
pub fn expanded(e: &mut Engine<0xb70>, x: Input) -> Output<Receipt> {
    e.block::<false>(x)
}
// Catch-up's pending queue and quorum writer have their own call boundaries.
type Pending = [u64; 41];
type Receipt = [u64; 45];
type Ring = VecDeque<(u64, Value)>;
type Tree = BTreeMap<u64, Value>;

#[repr(C)]
struct Writer {
    buffer: std::mem::ManuallyDrop<Vec<u8>>,
    opaque: [u64; 7],
}
impl Drop for Writer {
    fn drop(&mut self) {
        unsafe { release_writer(self) }
    }
}
#[repr(C)]
struct Recorder {
    bucket: [u8; 0x48],
    writer: Option<Writer>,
    date: u32,
    last: [u32; 3],
    hour: u16,
    flush: bool,
    pad: [u8; 0xb5],
}
unsafe extern "Rust" {
    fn start_catchup(state: *mut (), clock: &Clock, round: u64, replay: bool);
    fn pending(queue: &mut [u64; 4], cutoff: &Clock) -> Vec<Pending>;
    fn receipts(rows: (std::vec::IntoIter<Pending>, *mut ())) -> Vec<Receipt>;
    fn apply_catchup(state: *mut (), rows: Vec<Prepared>) -> Vec<[u64; 3]>;
    fn join_catchup(indexed: Vec<Indexed>, results: Vec<[u64; 3]>) -> Vec<Option<Merged>>;
    fn finish_catchup(actions: (Drain, &&Header)) -> Vec<u8>;
    fn end_catchup(state: *mut (), replay: bool) -> End;
    fn action_search(rows: &Ring, key: &u64) -> Result<usize, usize>;
    fn promote(rows: Ring) -> Tree;
    fn demote(tree: Tree) -> Ring;
    fn ring_insert(rows: &mut Ring, index: usize, pair: (u64, Value));
    fn tree_insert(entry: std::collections::btree_map::VacantEntry<'_, u64, Value>, value: Value);
    fn rotate(bucket: &mut [u8; 0x48], time: &Clock) -> (u32, u16, Option<String>);
    fn create_writer(path: String) -> Writer;
    fn release_writer(writer: &mut Writer);
    fn write_digest(writer: &mut Writer, time: &Clock, row: (Digest, u64));
    static FLUSH: bool;
    fn lazy(writer: &mut Writer) -> *mut ();
    fn flush(ptr: *mut ()) -> std::io::Result<()>;
    fn query_catchup(q: &VecDeque<(u64, Digest)>, key: &u64) -> Result<usize, usize>;
    fn save_catchup(request: Save<'_>, flag: bool) -> Vec<u8>;
    fn prune_raw(h: &mut History, key: &u64) -> History;
    fn prune_digest(h: &mut History, key: &u64) -> History;
    fn select_catchup(engine: *mut ()) -> [u64; 16];
}
impl Actions {
    #[inline(always)]
    fn put(&mut self, key: u64, value: Value) -> Option<Value> {
        if let Self::Large(tree) = self
            && tree.len() < 32
        {
            *self = Self::Small(unsafe { demote(std::mem::take(tree)) });
        }
        if let Self::Small(rows) = self {
            match unsafe { action_search(rows, &key) } {
                Ok(i) => return Some(std::mem::replace(&mut rows[i].1, value)),
                Err(i) if rows.len() < 64 => {
                    unsafe { ring_insert(rows, i, (key, value)) };
                    return None;
                }
                Err(_) => *self = Self::Large(unsafe { promote(std::mem::take(rows)) }),
            }
        }
        let Self::Large(tree) = self else {
            unreachable!()
        };
        match tree.entry(key) {
            std::collections::btree_map::Entry::Occupied(mut entry) => Some(entry.insert(value)),
            std::collections::btree_map::Entry::Vacant(entry) => {
                unsafe { tree_insert(entry, value) };
                None
            }
        }
    }
}
impl Recorder {
    #[inline(always)]
    fn publish(&mut self, when: Clock, row: (Digest, u64)) {
        let (date, hour, path) = unsafe { rotate(&mut self.bucket, &when) };
        let Some(writer) = &mut self.writer else {
            return;
        };
        if let Some(path) = path {
            *writer = unsafe { create_writer(path) };
            self.date = date;
            self.hour = hour;
        }
        unsafe { write_digest(writer, &when, row) }
        self.last = [when.0 as u32, (when.0 >> 32) as u32, when.1];
        if self.flush
            && unsafe { FLUSH }
            && let Some(writer) = &mut self.writer
        {
            drop(unsafe { flush(lazy(writer)) });
        }
    }
}

#[unsafe(no_mangle)]
pub fn catchup(e: &mut Engine<0>, x: Input) -> Output<Receipt> {
    e.block::<true>(x)
}
const _: () = {
    assert!(offset_of!(State<0>, stored) == 0x60 && offset_of!(State<0>, queue) == 0x40c0);
    assert!(size_of::<Save>() == 32 && size_of::<Writer>() == 80);
    assert!(size_of::<Pending>() == 328 && size_of::<Receipt>() == 360);
    assert!(
        offset_of!(Recorder, writer) == 0x48
            && offset_of!(Recorder, last) == 0x9c
            && offset_of!(Recorder, flush) == 0xaa
    );

    assert!(size_of::<Option<Merged>>() == 64 && size_of::<Option<Vec<u8>>>() == 24);
    assert!(offset_of!(Header, round) == 24 && offset_of!(Header, clock) == 56);
    assert!(offset_of!(State<0>, height) == 40 && offset_of!(State<0>, time) == 24);
    assert!(size_of::<Prepared>() == 32 && size_of::<Indexed>() == 40 && size_of::<Row>() == 40);
    assert!(offset_of!(Quorum, digest) == 72 && offset_of!(Indexed, prefix) == 8);
    assert!(offset_of!(Output<Receipt>, end) == 48 && offset_of!(Output<Receipt>, post) == 120);
    assert!(offset_of!(Engine<0>, state) == 0x450 && offset_of!(Engine<0>, counter) == 0x458);
    assert!(offset_of!(Engine<0>, raw) == 0x3e0 && offset_of!(Engine<0>, linked) == 0x400);
    assert!(offset_of!(State<0>, feature) == 0xb9a && offset_of!(State<0>, freeze) == 0x10e8);
    assert!(offset_of!(State<0xb70>, timing) == 0x12a0);
    assert!(
        offset_of!(State<0xb70>, feature) == 0x170a && offset_of!(State<0xb70>, freeze) == 0x1c58
    );
    assert!(size_of::<Input>() == 32 && size_of::<Quorum>() == 104 && size_of::<Merged>() == 64);
    assert!(size_of::<Output<Receipt>>() == 256 && offset_of!(Output<Receipt>, changed) == 248);
};
