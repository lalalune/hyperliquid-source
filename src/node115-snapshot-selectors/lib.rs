//! Selected node115 snapshot routes; no collection, callback or request API.
#![no_std]
#![forbid(unsafe_code)]

const ALL: u64 = 1 << 63;
const SPECIAL: u64 = ALL + 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerAdmission {
    AllCollection,
    LimitExit,
    Explicit,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WrapperKind {
    First,
    Second,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OuterPath {
    Special,
    Worker0,
    Worker1,
    Worker2,
    Worker3,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OuterSelection {
    pub path: OuterPath,
    pub normalized_mode: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitPrefix {
    KnownSelectedReturn,
    OtherUnclosedRoute,
}

pub fn worker_admission(selector: u64, count: u64) -> WorkerAdmission {
    if selector == ALL {
        WorkerAdmission::AllCollection
    } else if count >= 101 {
        WorkerAdmission::LimitExit
    } else {
        WorkerAdmission::Explicit
    }
}

pub fn outer_selection(
    which: WrapperKind,
    selector: u64,
    selector_byte: u8,
    raw_mode: u64,
) -> OuterSelection {
    let normalized_mode = u64::from(raw_mode as u32 != 0);
    let nonzero = selector_byte != 0;
    let path = if selector == SPECIAL {
        OuterPath::Special
    } else {
        match (which, nonzero) {
            (WrapperKind::First, true) => OuterPath::Worker0,
            (WrapperKind::First, false) => OuterPath::Worker2,
            (WrapperKind::Second, true) => OuterPath::Worker3,
            (WrapperKind::Second, false) => OuterPath::Worker1,
        }
    };
    OuterSelection {
        path,
        normalized_mode,
    }
}

pub fn mode_gate_opens(mode: u64) -> bool {
    mode == 1
}

/// Only the measured positive guard. Other routes may also return; they are unclosed.
pub fn selected_exit_prefix(tag: u16) -> ExitPrefix {
    if (266..=351).contains(&tag) {
        ExitPrefix::KnownSelectedReturn
    } else {
        ExitPrefix::OtherUnclosedRoute
    }
}

#[cfg(test)]
extern crate std;
#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;
    fn classify(f: &[&str]) -> std::string::String {
        match f[0] {
            "W" => {
                assert_eq!(f.len(), 4);
                let owner: u8 = f[1].parse().unwrap();
                assert!(owner < 4);
                match worker_admission(f[2].parse().unwrap(), f[3].parse().unwrap()) {
                    WorkerAdmission::AllCollection => "A".into(),
                    WorkerAdmission::LimitExit => "L".into(),
                    WorkerAdmission::Explicit => "E".into(),
                }
            }
            "O" => {
                assert_eq!(f.len(), 5);
                let index: usize = f[1].parse().unwrap();
                let which = [WrapperKind::First, WrapperKind::Second][index];
                let selected = outer_selection(
                    which,
                    f[2].parse().unwrap(),
                    f[3].parse().unwrap(),
                    f[4].parse().unwrap(),
                );
                let code = match selected.path {
                    OuterPath::Special => 4,
                    OuterPath::Worker0 => 0,
                    OuterPath::Worker1 => 1,
                    OuterPath::Worker2 => 2,
                    OuterPath::Worker3 => 3,
                };
                std::format!("{}\t{}", code, selected.normalized_mode)
            }
            "M" => {
                assert_eq!(f.len(), 3);
                let owner: u8 = f[1].parse().unwrap();
                assert!(owner < 4);
                std::format!("{}", u8::from(mode_gate_opens(f[2].parse().unwrap())))
            }
            "X" => {
                assert_eq!(f.len(), 2);
                match selected_exit_prefix(f[1].parse().unwrap()) {
                    ExitPrefix::KnownSelectedReturn => "K".into(),
                    ExitPrefix::OtherUnclosedRoute => "U".into(),
                }
            }
            _ => panic!("unknown input operation"),
        }
    }

    #[test]
    fn target_smoke_rows() {
        for line in include_str!("target-smoke.tsv").lines() {
            let f: Vec<_> = line.split('\t').collect();
            let n = match f[0] {
                "W" => 4,
                "O" => 5,
                "M" => 3,
                "X" => 2,
                _ => panic!("operation"),
            };
            assert_eq!(classify(&f[..n]), f[n..].join("\t"), "{line}");
        }
    }
}

/// Raw input words and flags copied from the wrapper. Addresses are opaque.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkerInput {
    pub words: [u64; 3],
    pub flags: [u8; 2],
    pub callback_va: u64,
    /// R15 is unspecified on the zero-mode path.
    pub mode_context: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NextStage {
    SpecialBuilder {
        offset: usize,
        builder_va: u64,
    },
    Collection {
        offset: usize,
    },
    Parse {
        parser_va: u64,
    },
    Limit {
        release: Option<[u64; 3]>,
        header: [u64; 2],
        exit: ExitPrefix,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dispatch {
    pub outer: OuterSelection,
    pub worker: Option<WorkerInput>,
    pub next: NextStage,
}

fn release_args([size, pointer, _]: [u64; 3]) -> Option<[u64; 3]> {
    (size != 0).then_some([pointer, size, 0])
}

/// Project a readable 27-byte wrapper input through the actual worker guard.
/// On the limit route the optional release precedes the exit helper.
pub fn dispatch(
    which: WrapperKind,
    input: &[u8; 27],
    raw_mode: u64,
    context_word: u64,
) -> Dispatch {
    let words =
        core::array::from_fn(|i| u64::from_le_bytes(input[i * 8..][..8].try_into().unwrap()));
    let outer = outer_selection(which, words[0], input[26], raw_mode);
    let first = which == WrapperKind::First;
    let (offset, builder_va, parser_va) = if first {
        (0x970, 0x231ef30, 0x2c6fa00)
    } else {
        (0x14e0, 0x231e880, 0x2c6fdb0)
    };
    if outer.path == OuterPath::Special {
        return Dispatch {
            outer,
            worker: None,
            next: NextStage::SpecialBuilder { offset, builder_va },
        };
    }
    let worker = WorkerInput {
        words,
        flags: [input[24], input[25]],
        callback_va: match outer.path {
            OuterPath::Worker0 | OuterPath::Worker3 => 0x2785d10,
            _ => 0x2774990,
        },
        mode_context: mode_gate_opens(outer.normalized_mode).then_some(context_word),
    };
    let next = match worker_admission(words[0], words[2]) {
        WorkerAdmission::AllCollection => NextStage::Collection {
            offset: if first { 0x7c8 } else { 0x1338 },
        },
        WorkerAdmission::Explicit => NextStage::Parse { parser_va },
        WorkerAdmission::LimitExit => NextStage::Limit {
            release: release_args(words),
            header: [0x158, words[0]],
            exit: selected_exit_prefix(0x158),
        },
    };
    Dispatch {
        outer,
        worker: Some(worker),
        next,
    }
}

/// Boundaries of the explicit-selector path. The caller supplies storage and
/// opaque helper behavior. Returning from exit means a normal helper return.
pub trait SelectorEffects {
    fn parse(&mut self, parser_va: u64, words: [u64; 3]) -> [u8; 112];
    fn allocate_pair(&mut self) -> Option<&mut [u64; 2]>;
    fn allocation_failure(&mut self, alignment: usize, size: usize);
    fn release(&mut self, args: [u64; 3]);
    fn exit(&mut self, record: &[u8], prefix: ExitPrefix);
    fn consume(&mut self, callee_va: u64, pair: [u64; 2]);
}

#[derive(Debug, PartialEq, Eq)]
pub enum SelectorOutcome {
    Deferred(Dispatch),
    Limit,
    ParserExit,
    AllocationFailure,
    ConsumersCalled,
}

/// Advance through both reads of the singleton, stopping before either
/// consumer result is interpreted. Deferred paths perform no helper calls.
pub fn advance_selector(
    which: WrapperKind,
    input: &[u8; 27],
    raw_mode: u64,
    context_word: u64,
    effects: &mut impl SelectorEffects,
) -> SelectorOutcome {
    let route = dispatch(which, input, raw_mode, context_word);
    let parser_va = match route.next {
        NextStage::Limit {
            release,
            header,
            exit,
        } => {
            if let Some(args) = release {
                effects.release(args);
            }
            // Only the first 16 bytes are initialized here in the target.
            let mut record = [0; 16];
            record[..8].copy_from_slice(&header[0].to_le_bytes());
            record[8..16].copy_from_slice(&header[1].to_le_bytes());
            effects.exit(&record, exit);
            return SelectorOutcome::Limit;
        }
        NextStage::Parse { parser_va } => parser_va,
        _ => return SelectorOutcome::Deferred(route),
    };
    let words = route.worker.unwrap().words;
    let result = effects.parse(parser_va, words);
    let tag = u16::from_le_bytes([result[0], result[1]]);
    if tag != 0x1a2 {
        effects.exit(&result, selected_exit_prefix(tag));
        if let Some(args) = release_args(words) {
            effects.release(args);
        }
        return SelectorOutcome::ParserExit;
    }
    let Some(slot) = effects.allocate_pair() else {
        effects.allocation_failure(8, 16);
        return SelectorOutcome::AllocationFailure;
    };
    *slot = [
        u64::from_le_bytes(result[8..16].try_into().unwrap()),
        u64::from_le_bytes(result[16..24].try_into().unwrap()),
    ];
    let pair = *slot;
    if let Some(args) = release_args(words) {
        effects.release(args);
    }
    let consumers = match which {
        WrapperKind::First => [0x2c6f0b0, 0x2c6ecb0],
        WrapperKind::Second => [0x2c6eed0, 0x2c6edc0],
    };
    for callee in consumers {
        effects.consume(callee, pair);
    }
    SelectorOutcome::ConsumersCalled
}

/// Opaque three-word records, in little-endian stack order.
pub type SnapshotRecord = [u64; 3];

/// Initialized prefix at worker stack +0x200. The short form leaves
/// sixteen trailing bytes unspecified.
#[derive(Debug, PartialEq, Eq)]
pub enum JoinInput {
    Short {
        marker: u64,
        records: [SnapshotRecord; 2],
    },
    Full([SnapshotRecord; 3]),
}

pub trait JoinEffects: SelectorEffects {
    /// Take the results saved by the preceding two consume calls.
    fn consumer_results(&mut self) -> (SnapshotRecord, [SnapshotRecord; 3]);
    fn transform(
        &mut self,
        va: u64,
        input: SnapshotRecord,
        flag: u8,
        callback: u64,
    ) -> SnapshotRecord;
    /// Update the worker accumulator and save the helper result for cleanup.
    /// Return its first word.
    fn insert(&mut self, va: u64, first: SnapshotRecord, input: JoinInput) -> u64;
}

#[derive(Debug, PartialEq, Eq)]
pub struct JoinedSelector {
    pub result_word: u64,
    pub retained: Option<SnapshotRecord>,
    pub worker: OuterPath,
}

/// Normal returns only. Earlier stops preserve advance_selector's outcome.
pub fn join_selector(
    which: WrapperKind,
    input: &[u8; 27],
    raw_mode: u64,
    context_word: u64,
    effects: &mut impl JoinEffects,
) -> Result<JoinedSelector, SelectorOutcome> {
    let outcome = advance_selector(which, input, raw_mode, context_word, effects);
    if outcome != SelectorOutcome::ConsumersCalled {
        return Err(outcome);
    }
    let route = dispatch(which, input, raw_mode, context_word);
    let worker = route.worker.unwrap();
    let (transform, insert) = match route.outer.path {
        OuterPath::Worker0 | OuterPath::Worker3 => (0x22b6070, 0x2dc2a60),
        OuterPath::Worker1 | OuterPath::Worker2 => (0x22b6220, 0x2dc31b0),
        OuterPath::Special => unreachable!(),
    };
    let (first, [a, b, c]) = effects.consumer_results();
    let mut convert =
        |record| effects.transform(transform, record, worker.flags[0], worker.callback_va);
    let records = [convert(a), convert(b)];
    let (payload, retained) = if worker.flags[1] == 0 {
        (
            JoinInput::Short {
                marker: ALL,
                records,
            },
            Some(c),
        )
    } else {
        (JoinInput::Full([records[0], records[1], convert(c)]), None)
    };
    Ok(JoinedSelector {
        result_word: effects.insert(insert, first, payload),
        retained,
        worker: route.outer.path,
    })
}

/// The accumulator lives in the effect implementation. These arguments
/// distinguish its two output envelopes and preserve wrapper RDX and RCX.
#[derive(Debug, PartialEq, Eq)]
pub struct SnapshotOutput {
    pub callee_va: u64,
    pub descriptor_va: u64,
    pub arguments: [u64; 2],
    pub context: Option<u64>,
}

pub trait OutputEffects: JoinEffects {
    fn discard_insert_result(&mut self, va: u64);
    fn discard_field(&mut self, va: u64, address: u64);
    fn release_pair(&mut self, bytes: u64, extra: u64);
    fn output(&mut self, call: SnapshotOutput) -> u64;
    /// Model the first indirect slot on a non-null output, without dereferencing it.
    fn invoke_first_slot(&mut self, handle: u64);
}

/// Run one explicit selection up to accumulator cleanup. As in the worker,
/// the retained record must describe a valid, bounded collection. Addresses
/// are opaque tokens. Arithmetic follows the worker's 64-bit instructions.
pub fn output_selector(
    which: WrapperKind,
    input: &[u8; 27],
    raw_mode: u64,
    context_word: u64,
    arguments: [u64; 2],
    effects: &mut impl OutputEffects,
) -> Result<(), SelectorOutcome> {
    let joined = join_selector(which, input, raw_mode, context_word, effects)?;
    let (discard, plain, contextual) = match joined.worker {
        OuterPath::Worker0 | OuterPath::Worker3 => (0x22f9a90, 0x26a5100, 0x26a5f70),
        OuterPath::Worker1 | OuterPath::Worker2 => (0x22fa360, 0x26a6650, 0x26a5890),
        OuterPath::Special => unreachable!(),
    };
    if joined.result_word != SPECIAL {
        effects.discard_insert_result(discard);
    }
    if let Some([capacity, base, len]) = joined.retained {
        let mut field = base.wrapping_add(24);
        for _ in 0..len {
            effects.discard_field(0x230af10, field);
            field = field.wrapping_add(200);
        }
        if capacity != 0 {
            effects.release([base, capacity.wrapping_mul(200), 0]);
        }
    }
    effects.release_pair(16, 0);
    let context = dispatch(which, input, raw_mode, context_word)
        .worker
        .unwrap()
        .mode_context;
    let (callee_va, descriptor_va) = if context.is_some() {
        (contextual, 0x642cd30)
    } else {
        (plain, 0x642cd18)
    };
    let handle = effects.output(SnapshotOutput {
        callee_va,
        descriptor_va,
        arguments,
        context,
    });
    if handle != 0 {
        effects.invoke_first_slot(handle);
    }
    Ok(())
}

/// Two matching optional slots and the final word at worker stack +0x90.
/// None leaves the slot payload unspecified, even when the tail is zero.
#[derive(Debug, PartialEq, Eq)]
pub struct SnapshotEndpoints {
    pub slots: [Option<SnapshotRecord>; 2],
    pub tail: u64,
}

pub trait AccumulatorEffects: OutputEffects {
    /// Read the first two words of the accumulator updated by insert.
    fn header(&self) -> [u64; 2];
    /// Only requested for a populated sentinel representation.
    fn endpoint_words(&self) -> [u64; 2];
    fn discard_endpoints(&mut self, va: u64, endpoints: SnapshotEndpoints);
    fn discard_ring(&mut self, va: u64);
}

/// Continue the explicit worker through its normal epilogue. The effect
/// provider owns the same accumulator across insertion, output and cleanup.
pub fn finish_selector(
    which: WrapperKind,
    input: &[u8; 27],
    raw_mode: u64,
    context_word: u64,
    arguments: [u64; 2],
    effects: &mut impl AccumulatorEffects,
) -> Result<(), SelectorOutcome> {
    output_selector(which, input, raw_mode, context_word, arguments, effects)?;
    let (ring, endpoints) = match dispatch(which, input, raw_mode, context_word).outer.path {
        OuterPath::Worker0 | OuterPath::Worker3 => (0x25006c0, 0x2480b30),
        OuterPath::Worker1 | OuterPath::Worker2 => (0x24ff0b0, 0x24832e0),
        OuterPath::Special => unreachable!(),
    };
    let [tag, base] = effects.header();
    if tag == ALL {
        let (slot, tail) = if base == 0 {
            (None, 0)
        } else {
            let [extra, tail] = effects.endpoint_words();
            (Some([0, base, extra]), tail)
        };
        effects.discard_endpoints(
            endpoints,
            SnapshotEndpoints {
                slots: [slot; 2],
                tail,
            },
        );
    } else {
        effects.discard_ring(ring);
        let [capacity, address] = effects.header();
        if capacity != 0 {
            effects.release([address, capacity.wrapping_mul(96), 0]);
        }
    }
    Ok(())
}

/// Memory reads for the two normal-return ring helpers. Addresses are
/// opaque, including the allocation token used by SelectorEffects::release.
pub trait RingEffects: OutputEffects {
    fn block_size(&mut self, address: u64) -> u64;
    fn block_address(&mut self, address: u64) -> u64;
}

/// Implementation of AccumulatorEffects::discard_ring for a four-word
/// accumulator. The caller supplies a valid bounded ring and the helper
/// address selected by finish_selector. Unknown helpers have no effects.
/// The caller retains responsibility for releasing the outer allocation.
pub fn discard_snapshot_ring(
    va: u64,
    [capacity, base, head, length]: [u64; 4],
    effects: &mut impl RingEffects,
) -> Option<()> {
    let payload = match va {
        0x25006c0 => 0x24a9b70,
        0x24ff0b0 => 0x24aa210,
        _ => return None,
    };
    if length == 0 {
        return Some(());
    }
    let start = if head >= capacity {
        head - capacity
    } else {
        head
    };
    let first = length.min(capacity.wrapping_sub(start));
    for (offset, count) in [(start, first), (0, length - first)] {
        let mut entry = base.wrapping_add(offset.wrapping_mul(96));
        for _ in 0..count {
            let bytes = effects.block_size(entry);
            if bytes != 0 {
                let address = effects.block_address(entry.wrapping_add(8));
                effects.release([address, bytes, 0]);
            }
            effects.discard_field(payload, entry.wrapping_add(24));
            entry = entry.wrapping_add(96);
        }
    }
    Some(())
}

/// Reads from bounded, valid snapshot structures using opaque address tokens.
pub trait PayloadEffects: OutputEffects {
    fn word(&mut self, address: u64) -> u64;
}

/// Handles the two payload calls made by discard_snapshot_ring. Other
/// discard_field calls remain with the caller, including the inner record.
pub fn discard_snapshot_payload(
    va: u64,
    payload: u64,
    effects: &mut impl PayloadEffects,
) -> Option<()> {
    let stride = match va {
        0x24a9b70 => 208,
        0x24aa210 => 200,
        _ => return None,
    };
    let first = effects.word(payload);
    let shifted = first == 1 << 63;
    let mut header = payload.wrapping_add(if shifted { 8 } else { 0 });
    for index in 0..if shifted { 2 } else { 3 } {
        let base = effects.word(header.wrapping_add(8));
        let count = effects.word(header.wrapping_add(16));
        let mut record = base;
        for _ in 0..count {
            let offset = if effects.word(record) == 0 { 32 } else { 8 };
            effects.discard_field(0x230af10, record.wrapping_add(offset));
            record = record.wrapping_add(stride);
        }
        // Only the unshifted first capacity was saved across the loop.
        let capacity = if index == 0 && !shifted {
            first
        } else {
            effects.word(header)
        };
        if capacity != 0 {
            effects.release([base, capacity.wrapping_mul(stride), 0]);
        }
        header = header.wrapping_add(24);
    }
    Some(())
}

/// Normal return from 0x230af10. The caller supplies a valid, acyclic
/// record tree with depth bounded by the available call stack.
fn discard_record(address: u64, effects: &mut impl PayloadEffects) {
    fn block(field: u64, effects: &mut impl PayloadEffects) {
        let size = effects.word(field);
        if size != 0 {
            let token = effects.word(field.wrapping_add(8));
            effects.release([token, size, 0]);
        }
    }
    block(address, effects);
    block(address.wrapping_add(24), effects);
    let base = effects.word(address.wrapping_add(56));
    let length = effects.word(address.wrapping_add(64));
    let mut child = base;
    for _ in 0..length {
        discard_record(child, effects);
        child = child.wrapping_add(168);
    }
    let capacity = effects.word(address.wrapping_add(48));
    if capacity != 0 {
        effects.release([base, capacity.wrapping_mul(168), 0]);
    }
    block(address.wrapping_add(72), effects);
}

/// Implementation of OutputEffects::discard_field for retained output
/// and both ring payloads. Unknown targets leave the fixture untouched.
pub fn discard_snapshot_field(
    va: u64,
    address: u64,
    effects: &mut impl PayloadEffects,
) -> Option<()> {
    if va == 0x230af10 {
        discard_record(address, effects);
        Some(())
    } else {
        discard_snapshot_payload(va, address, effects)
    }
}

/// Stop at the special builder's first reservation or overflow call,
/// or at the merge point when no reservation is needed.
#[derive(Debug, PartialEq, Eq)]
pub enum SpecialCapacity {
    Skip,
    Reserve {
        helper_va: u64,
        additional: u64,
        alignment: u64,
        stride: u64,
    },
    Overflow {
        location_va: u64,
        call_slot_va: u64,
    },
}

impl Dispatch {
    /// Resume after the selected builder's producer returned three words.
    /// The middle word is unused here. Supply valid, bounded opaque addresses
    /// and a reader for little-endian qwords. No other route reads memory.
    pub fn special_capacity(
        &self,
        [mut node, _, mut remaining]: [u64; 3],
        mut read: impl FnMut(u64) -> u64,
    ) -> Option<SpecialCapacity> {
        if !matches!(self.next, NextStage::SpecialBuilder { .. }) {
            return None;
        }
        let mut total = 0u64;
        while remaining != 0 && node != 0 {
            let Some(sum) = total.checked_add(read(node.wrapping_add(16))) else {
                return Some(SpecialCapacity::Overflow {
                    location_va: 0x642d728,
                    call_slot_va: 0x64df520,
                });
            };
            total = sum;
            remaining -= 1;
            if remaining != 0 {
                node = read(node.wrapping_add(24));
            }
        }
        Some(if total == 0 {
            SpecialCapacity::Skip
        } else {
            SpecialCapacity::Reserve {
                helper_va: 0x231e050,
                additional: total,
                alignment: 8,
                stride: 80,
            }
        })
    }
}
