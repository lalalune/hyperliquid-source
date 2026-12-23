//! Node #115 VoteEthFinalizedWithdrawal action body `0x2c02dd0` (FDE
//! `0x2c02dd0..0x2c03083`, reached from dispatch arm 47 at `0x2bdbd73` and
//! from `0x2c08451`). It gates the amount, runs the Bridge2 state step
//! `0x44d7b10` through slot `0x64e7a68`, and after a decision builds the
//! ledger update `LedgerDelta::Withdraw` for the sink behind slot
//! `0x64e6ad0`.
//!
//! `0x54f2b10` is the same instruction sequence (only an unwind cleanup
//! callee differs). `0x54f2840` is a second instantiation with other
//! Exchange offsets. Its sink is `0x51fb310` (slot `0x64ebc18`), which
//! records the update ([`RecordingLedger`]). It builds the same delta.
//! Evidence:
//! `research/work-items/RE-005-node115-bridge-request-mutation/finalized-withdrawal-ledger-event/`
//! and, for the recorder, `.../ledger-recorder-emulation/`.

mod epoch;
pub use epoch::withdrawal_signer_image;

use std::fmt;

use crate::state::{WithdrawalEntryError, BRIDGE2_OK_DISCRIMINANT};

/// `movabs rax, 0xccccccccccccccc; cmp r12, rax; jae` at
/// `0x2c02dea..0x2c02df7` on the amount at input +0x28. `0x44d7b10` repeats
/// the same bound, so from this caller its copy never fires.
pub const AMOUNT_LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;

/// Error word stored at `0x2c02f9e` with the amount at +8. Display arm
/// `0x46f08fd`: "Invalid input number".
pub const INVALID_INPUT_NUMBER: u16 = 0x154;

/// Error word of the `Err` value that the perp DEX 0 lookup builds eagerly
/// (`0x2c02e9e`, released by `0x44e0810`) and unwraps (`0x2c03022`).
/// Display arm `0x46f0d64`: "Invalid perp DEX".
pub const INVALID_PERP_DEX: u16 = 0x156;

/// Divisor of both conversions: f64 1e6 at `0x4599a0`.
pub const USD_SCALE: f64 = 1_000_000.0;

/// First qword of the delta (`0x2c02efb`). It is niche index 0, which is
/// the `{"type":"withdraw","usdc","nonce","fee"}` arm `0x53d3028` of
/// serializer `0x53d2ff0` and the no-release arm of `0x3fbb2a0`.
pub const WITHDRAW_DELTA_TAG: u64 = 0x8000_0000_0000_0000;

/// Bytes of the native delta moved into the sink (`mov edx, 0xb0` at
/// `0x2c02f6e`). Only the first 32 are written by `0x2c02dd0`.
pub const DELTA_IMAGE_LEN: usize = 0xb0;

/// Text of the unwrap at `0x2c03048`. The message at `0x7d3212` is followed
/// by the Debug form of the error. Debug `0x46ef6d0` formats the Display
/// form. The Location is `l1/src/dex_registry/clearinghouses.rs:11:29`.
pub const MISSING_PERP_DEX_PANIC: &str =
    "called `Result::unwrap()` on an `Err` value: Invalid perp DEX";

/// The error value 0x156. Its Debug form is its Display form, as in the
/// vtable `0x648c5f8` (drop `0x44e0810`, size 0x70, align 0x10, fmt
/// `0x46ef6d0`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InvalidPerpDex;

impl fmt::Display for InvalidPerpDex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Invalid perp DEX")
    }
}

impl fmt::Debug for InvalidPerpDex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The `LedgerDelta` variant built here. The other 23 variants of the
/// 24-entry tables at `0x7bf998` and `0x9237b4` are outside this model.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LedgerDelta {
    /// `usdc` at +0x08, `nonce` at +0x10, `fee` at +0x18.
    Withdraw { usdc: f64, nonce: u64, fee: f64 },
}

impl LedgerDelta {
    /// The 32 bytes of the native 0xb0-byte image that `0x2c02dd0` writes
    /// (`0x2c02ee1..0x2c02f05`). The remaining bytes are never written there.
    pub fn image_prefix(&self) -> [u8; 32] {
        let Self::Withdraw { usdc, nonce, fee } = *self;
        let mut image = [0u8; 32];
        image[..8].copy_from_slice(&WITHDRAW_DELTA_TAG.to_le_bytes());
        image[8..16].copy_from_slice(&usdc.to_bits().to_le_bytes());
        image[16..24].copy_from_slice(&nonce.to_le_bytes());
        image[24..].copy_from_slice(&fee.to_bits().to_le_bytes());
        image
    }
}

/// Receiver of the slot call at `0x2c02f91`: RSI users (moved), RDX time,
/// RCX hash and R8 delta (moved).
pub trait LedgerSink {
    fn record(
        &mut self,
        users: Vec<[u8; 20]>,
        time: &[u8; 12],
        hash: &[u8; 32],
        delta: LedgerDelta,
    );
}

/// `0x3fbb2a0` (slot `0x64e6ad0`, 52 call sites). It releases the delta's
/// owned fields and the users vector. It never reads RDI (Exchange +0xb9b
/// at `0x2c02f91`), RDX or RCX, and none of its instructions stores through
/// a memory operand.
#[derive(Clone, Copy, Debug, Default)]
pub struct DiscardLedger;

impl LedgerSink for DiscardLedger {
    fn record(
        &mut self,
        _users: Vec<[u8; 20]>,
        _time: &[u8; 12],
        _hash: &[u8; 32],
        _delta: LedgerDelta,
    ) {
    }
}

/// A packed chrono `NaiveDateTime`: the date word (year << 13 | ordinal << 4
/// | flags), the seconds of the day and the nanoseconds (1e9 or more inside
/// a leap second), each little-endian.
pub type Clock = [u8; 12];

/// The 12 bytes at `0x4679d0`, 262142-12-31 23:59:59.999999999. A shifted
/// `local_time` that leaves the date range becomes this value.
pub const CLOCK_MAX: Clock = [
    0xde, 0xd6, 0xff, 0x7f, 0x7f, 0x51, 0x01, 0x00, 0xff, 0xc9, 0x9a, 0x3b,
];

/// `0x15ed960` applied to the f64 0.1 at `0x4593e0`: 0 s and 1e8 ns.
pub const LOCAL_TIME_SHIFT_NANOS: i64 = 100_000_000;

/// One update as `0x51fb310` lays it out at `rsp+0x1c0` (0xf8 bytes): users
/// at +0x00, the delta at +0x18, the hash at +0xc8 and the block time at
/// +0xe8. The event-line serializer `0x51cb290` writes `time` (+0xe8),
/// `hash` (+0xc8) and `inner` (+0x00). `inner` is variant 3,
/// `LedgerUpdate { users, delta }`, of the 8-variant enum that `0x51cbc40`
/// serializes (`CDeposit`, `Delegation`, `CWithdrawal`, `LedgerUpdate`,
/// `ValidatorRewards`, `Funding`, `GossipPriorityAuctionRestart`,
/// `CreateSubAccount`). A non-negative first word (the users capacity)
/// selects it.
#[derive(Clone, Debug, PartialEq)]
pub struct LedgerRecord {
    pub users: Vec<[u8; 20]>,
    pub delta: LedgerDelta,
    pub hash: [u8; 32],
    pub time: [u8; 12],
}

/// The 0x118-byte block line that `0x51ca4e0` builds on its stack. The
/// serializer `0x51ce1a0` writes `local_time` (+0x100), `block_time`
/// (+0x10c), `block_number` (+0xf8) and `events` (the record at +0x00).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BlockLine<'a> {
    pub record: &'a LedgerRecord,
    pub block_number: u64,
    pub local_time: Clock,
    pub block_time: Clock,
}

/// The line the end-of-block drain `0x51fd0d0` builds for a buffer
/// (`0x51fde9b..0x51fe08e`). The serializer `0x51cd590` writes `local_time`
/// (+0x20), `block_time` (+0x2c), `block_number` (+0x18) and `events` (the
/// taken vector at +0x00).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EventsLine<'a> {
    pub events: &'a [LedgerRecord],
    pub block_number: u64,
    pub local_time: Clock,
    pub block_time: Clock,
}

/// The line writers called with the recorder (state +0xf58) as receiver:
/// two by `0x51ca4e0` and one by the drain `0x51fd0d0`, plus the stream flush
/// the drain runs on the freeze block. The 0xb0-byte writer keeps its stream,
/// an `Option` with its niche in the path capacity, at +0x48. How the line
/// writers select and rotate that stream is outside this model.
pub trait LineWriter {
    /// `0x4e3c5a0`, given the collector's clock reading.
    fn event_line(&mut self, now: &Clock, record: &LedgerRecord);
    /// `0x4e3be20`, given `local_time` and the block line.
    fn block_line(&mut self, local_time: &Clock, line: &BlockLine<'_>);
    /// `0x4e3d4a0`, given `local_time` and the drained buffer's line. After
    /// the line it syncs the stream as [`flush`](Self::flush) does when the
    /// writer byte +0xaa and the global byte `0x64ffe50` are both set
    /// (`0x4e3d5f6..0x4e3d632`). `0x51cf360` sets +0xaa in each of the eight
    /// ledger recorders and sets `0x64ffe50` from
    /// `--disable-output-file-buffering`, so an implementation for such a
    /// recorder flushes after the line exactly when that flag is set.
    fn events_line(&mut self, local_time: &Clock, line: &EventsLine<'_>);
    /// The flush of the stream at writer +0x48 (`0x51fe0ed..0x51fe119` for
    /// this recorder). A `None` stream (`i64::MIN` at +0x48) does nothing.
    /// Otherwise `0x14c3950` returns its `BufWriter<File>`. If the stream has
    /// no writer yet (`i64::MIN` at +0x60), that call opens a clone of the
    /// path for append and create with mode 0o666 and gives it a 0x4000-byte
    /// buffer. An open error panics with `"{path}: {error}"`
    /// (`base/src/liner.rs:75:29`). `0x1533e80` then writes the buffer out:
    /// `EINTR` is retried, and a zero-length write fails with the
    /// `WriteZero` message at `0x63fd680`. Unwritten bytes move to the front
    /// of the buffer. The drain drops the error with `0x14c4d00`.
    fn flush(&mut self);
}

/// The word at recorder +0xb0 (state +0x1008), with its niche in a vector
/// capacity. `0x51ca4e0` reads 1 for a capacity and `word ^ 2^63` otherwise.
#[derive(Clone, Debug, PartialEq)]
pub enum RecorderMode {
    /// `0x8000000000000000`: one event line per update.
    EventLine,
    /// A capacity, with the pointer at +0xb8 and the length at +0xc0. The
    /// record is moved to `pointer + 0xf8 * length` (`0x51ca541`).
    Buffer(Vec<LedgerRecord>),
    /// `0x8000000000000002`: one block line per update, if a block time is
    /// set.
    BlockLine,
}

/// The recorder at state +0xf58: the writer's 0xb0 bytes, then the mode.
#[derive(Clone, Debug, PartialEq)]
pub struct LedgerRecorder<W> {
    pub writer: W,
    pub mode: RecorderMode,
}

/// `0x51fb310` (slot `0x64ebc18`), the sink of the recording instantiation
/// `0x54f2840`, and the recorder `0x51ca4e0` it calls. The fields are read
/// relative to its RDI, state +0x7c0.
pub struct RecordingLedger<W, C> {
    /// State +0xf58 (`self+0x798`). It is `None` when its first word is
    /// `0x8000000000000000` (`0x51fb369`). The update is then dropped
    /// without a clock read.
    pub recorder: Option<LedgerRecorder<W>>,
    /// The u64 at state +0x1310 (`self+0xb50`), the block line's
    /// `block_number`. `0x5483f50` stores the state height (+0x28) plus one,
    /// `u64::MAX` on wrap, here and at +0x28 (`0x5483fd3..0x5484024`).
    pub block_number: u64,
    /// The `Option<NaiveDateTime>` at state +0x1318 (`self+0xb58`), the
    /// block line's `block_time`. It is `None` when its date word is 0
    /// (`0x51ca582`). `0x5483f50` stores the block's 12 time bytes here
    /// (`0x548402b..0x5484039`).
    pub block_time: Option<Clock>,
    /// The byte at state +0x1328 (`self+0xb68`). If it is nonzero, the block
    /// line's `local_time` is 0.1 s later (`0x51ca5a3`).
    pub shift: u8,
    /// The wall clock behind slot `0x64e0990` (`0x1629690`).
    pub clock: C,
}

impl<W: LineWriter, C: FnMut() -> Clock> LedgerSink for RecordingLedger<W, C> {
    fn record(
        &mut self,
        users: Vec<[u8; 20]>,
        time: &[u8; 12],
        hash: &[u8; 32],
        delta: LedgerDelta,
    ) {
        let Some(recorder) = self.recorder.as_mut() else {
            return;
        };
        let now = (self.clock)();
        let record = LedgerRecord {
            users,
            delta,
            hash: *hash,
            time: *time,
        };
        match &mut recorder.mode {
            RecorderMode::EventLine => recorder.writer.event_line(&now, &record),
            RecorderMode::Buffer(records) => records.push(record),
            RecorderMode::BlockLine => {
                let Some(block_time) = self.block_time else {
                    return;
                };
                let mut local_time = (self.clock)();
                if self.shift != 0 {
                    local_time = shifted_local_time(local_time);
                }
                let line = BlockLine {
                    record: &record,
                    block_number: self.block_number,
                    local_time,
                    block_time,
                };
                recorder.writer.block_line(&local_time, &line);
            }
        }
    }
}

impl<W: LineWriter, C: FnMut() -> Clock> RecordingLedger<W, C> {
    /// This recorder's step of the end-of-block drain `0x51fd0d0` (slot
    /// `0x64ebc78`, called by `0x5486720` at `0x5488eab` with RDI = state
    /// +0x7c0). Without a block time nothing is drained (`0x51fd0e1`). A
    /// `None` recorder (`0x51fdea0`) or a non-buffer mode (`0x51fdead`) is
    /// skipped. Otherwise the vector is taken and left empty
    /// (`0x51fdedb..0x51fdef1`), the clock is read once, shifted by 0.1 s if
    /// the shift byte is set, and `0x4e3d4a0` receives one line with every
    /// buffered record, even when there is none. The records are then
    /// dropped (`0x5b1be90` each) and the vector freed. The drain's EDX flag,
    /// [`freeze_block`], only adds the flush of [`end_block`](Self::end_block).
    pub fn drain_block(&mut self) {
        let Some(block_time) = self.block_time else {
            return;
        };
        let Some(recorder) = self.recorder.as_mut() else {
            return;
        };
        let RecorderMode::Buffer(records) = &mut recorder.mode else {
            return;
        };
        let events = std::mem::take(records);
        let now = (self.clock)();
        let local_time = if self.shift == 0 {
            now
        } else {
            shifted_local_time(now)
        };
        let block_number = self.block_number;
        let line = EventsLine {
            events: &events,
            block_number,
            local_time,
            block_time,
        };
        recorder.writer.events_line(&local_time, &line);
    }

    /// This recorder's whole step of the drain `0x51fd0d0`:
    /// [`drain_block`](Self::drain_block), then, if `freeze` (the drain's EDX
    /// flag, [`freeze_block`]) is set, [`LineWriter::flush`]. The flush needs the
    /// block time (`0x51fd0e1`) and the recorder (`0x51fdea0`) that the drain
    /// needs, but not buffer mode: an event-line or block-line recorder jumps
    /// straight to the flag test (`js 0x51fe0e8` at `0x51fdeb5`).
    pub fn end_block(&mut self, freeze: bool) {
        self.drain_block();
        if !freeze || self.block_time.is_none() {
            return;
        }
        if let Some(recorder) = self.recorder.as_mut() {
            recorder.writer.flush();
        }
    }
}

/// `0x5489204`: `0x5486720` panics with this message (Location `0x64aa278`,
/// `l1/src/exchange/exchange.rs:607:17`) when the freeze height is set and
/// below the block height.
pub const FREEZE_HEIGHT_ASSERTION: &str =
    "assertion failed: freeze_height >= self.locus.context.height()";

/// The EDX flag that `0x5486720` passes to the drain `0x51fd0d0`
/// (`0x5488e79..0x5488e9a`). The freeze height is the `Option<u64>` at box
/// `+0x1c58`/`+0x1c60`, which the freeze setter `0x54c9b80` writes. The
/// height is the u64 at box `+0x28`. The drain's `self` is box `+0x7c0`, so
/// these are `self-0x7c0+...` in the drain's terms. The flag is set only on
/// the freeze block. A freeze height below the height fails the assertion at
/// `0x5488e8d`, after the collector `0x51fa7a0` and before the drain. When the
/// flag is set, `0x5486720` stores 1 to the global byte `0x64ffe51` after the
/// drain (`0x5488ecd`). The log sink `0x150b310` reads that byte.
pub fn freeze_block(freeze_height: Option<u64>, height: u64) -> Result<bool, &'static str> {
    match freeze_height {
        Some(freeze) if freeze < height => Err(FREEZE_HEIGHT_ASSERTION),
        Some(freeze) => Ok(freeze == height),
        None => Ok(false),
    }
}

/// `0x51d0aba`: the constructor panics with this message (Location
/// `0x64a3660`, `node/src/aux.rs:262:13`) when both mode flags are set. The
/// test at `0x51cf3fb` runs before any writer is built and after the flush
/// byte is stored.
pub const MODE_CONFLICT_PANIC: &str = "cannot set both batch_by_block and stream_with_block_info";

/// The argument bytes of the recorder constructor `0x51cf360` (slot
/// `0x64e7428`) that decide the eight recorders. The bytes are `+0x19..+0x1f`
/// for the seven `write-*` flags in field order, `+0x21` for `batch-by-block`
/// and `+0x22` for `stream-with-block-info`. The names follow
/// RE-008-output-flags-path-115, where the pollers build this argument from
/// the run command's flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecorderFlags {
    pub write_trades: bool,
    pub write_fills: bool,
    pub write_raw_book_diffs: bool,
    pub write_order_statuses: bool,
    pub write_misc_events: bool,
    pub write_hip3_oracle_updates: bool,
    pub write_system_and_core_writer_actions: bool,
    pub batch_by_block: bool,
    pub stream_with_block_info: bool,
}

/// The single mode `0x51cf360` gives every recorder, kept in `bl`. It is 1
/// for `batch-by-block` (`0x51cf3f7`). Otherwise it is twice the
/// `stream-with-block-info` byte (`add cl, cl` at `0x51cf4ac`), 0 or 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputMode {
    /// `bl` = 0: the base name and mode word `0x8000000000000000`.
    EventLine,
    /// `bl` = 1: the name formatted with template `0x44aec9` (`{}_by_block`)
    /// and an empty vector (0, 8, 0) as the mode.
    ByBlock,
    /// `bl` = 2: the name formatted with template `0x4415a7` (`{}_streaming`)
    /// and mode word `0x8000000000000002`.
    Streaming,
}

impl OutputMode {
    /// Both flags set is the panic at `0x51d0aba`.
    pub fn from_flags(
        batch_by_block: bool,
        stream_with_block_info: bool,
    ) -> Result<Self, &'static str> {
        match (batch_by_block, stream_with_block_info) {
            (true, true) => Err(MODE_CONFLICT_PANIC),
            (true, false) => Ok(Self::ByBlock),
            (false, true) => Ok(Self::Streaming),
            (false, false) => Ok(Self::EventLine),
        }
    }

    /// The directory name handed to the writer helper `0x1546700`.
    pub fn directory(self, base: &str) -> String {
        match self {
            Self::EventLine => base.to_owned(),
            Self::ByBlock => format!("{base}_by_block"),
            Self::Streaming => format!("{base}_streaming"),
        }
    }

    /// The recorder's mode word, as `0x51ca4e0` and the drain read it.
    pub fn recorder_mode(self) -> RecorderMode {
        match self {
            Self::EventLine => RecorderMode::EventLine,
            Self::ByBlock => RecorderMode::Buffer(Vec::new()),
            Self::Streaming => RecorderMode::BlockLine,
        }
    }
}

/// The base names of the eight recorders in slot order, `self+0x3b0 +
/// 0xc8 * i`. The gather copies at `0x51d073c..0x51d0800` place them there.
/// The construction order differs: TWAP statuses are built right after
/// fills, before raw book diffs.
pub const RECORDER_SLOTS: [&str; 8] = [
    "node_trades",
    "node_fills",
    "node_raw_book_diffs",
    "node_twap_statuses",
    "node_order_statuses",
    "misc_events",
    "hip3_oracle_updates",
    "system_and_core_writer_actions",
];

/// The slot of the withdraw recorder, `self+0x798` (state `+0xf58`).
pub const MISC_EVENTS_SLOT: usize = 5;

impl RecorderFlags {
    /// Whether slot `slot` gets a recorder. The fills byte also enables the
    /// TWAP statuses (`0x51cf4cf`, `0x51cf960`). A disabled slot keeps only
    /// the first word `i64::MIN` (None).
    pub fn enabled(&self, slot: usize) -> bool {
        match slot {
            0 => self.write_trades,
            1 | 3 => self.write_fills,
            2 => self.write_raw_book_diffs,
            4 => self.write_order_statuses,
            5 => self.write_misc_events,
            6 => self.write_hip3_oracle_updates,
            7 => self.write_system_and_core_writer_actions,
            _ => false,
        }
    }

    /// Every slot's directory name and mode, in slot order.
    pub fn recorders(&self) -> Result<[Option<(String, OutputMode)>; 8], &'static str> {
        let mode = OutputMode::from_flags(self.batch_by_block, self.stream_with_block_info)?;
        Ok(std::array::from_fn(|slot| {
            self.enabled(slot)
                .then(|| (mode.directory(RECORDER_SLOTS[slot]), mode))
        }))
    }
}

impl<W, C> RecordingLedger<W, C> {
    /// The recording ledger as `0x51cf360` leaves it for slot
    /// `MISC_EVENTS_SLOT`. `open` stands for the writer helpers `0x1546700`
    /// and `0x1546000`, given the directory name; their file handling is
    /// outside this model. `replica_s3_bucket` is the result of the lookup
    /// `0x154aa00` (slot `0x64e1058`). If it is present, even empty, the
    /// shift byte is set. At `0x51d0a80` rbp is `i64::MIN` on every path, so
    /// the byte is `first word != i64::MIN`. The date word is 0
    /// (`0x51d0a75`), so there is no block time. The block number at
    /// `+0xb50` is not written. It is read only after `0x5483f50` stores it
    /// together with a block time.
    pub fn new(
        flags: &RecorderFlags,
        replica_s3_bucket: Option<&str>,
        open: impl FnOnce(&str) -> W,
        clock: C,
    ) -> Result<Self, &'static str> {
        let recorders = flags.recorders()?;
        let recorder = recorders[MISC_EVENTS_SLOT]
            .as_ref()
            .map(|(directory, mode)| LedgerRecorder {
                writer: open(directory),
                mode: mode.recorder_mode(),
            });
        Ok(Self {
            recorder,
            block_number: 0,
            block_time: None,
            shift: u8::from(replica_s3_bucket.is_some()),
            clock,
        })
    }
}

fn clock_word(clock: &Clock, index: usize) -> u32 {
    u32::from_le_bytes(clock[4 * index..4 * index + 4].try_into().unwrap())
}

/// Days from 0001-01-01 to 1 January of `year`.
fn days_before(year: i64) -> i64 {
    let past = year - 1;
    365 * past + past.div_euclid(4) - past.div_euclid(100) + past.div_euclid(400)
}

/// chrono's packed date for the first ordinal of `year`. The flags are the
/// common-year bit and a weekday code (1 to 7, from the previous 31
/// December).
fn first_day_of(year: i64) -> u32 {
    let common = year % 4 != 0 || (year % 100 == 0 && year % 400 != 0);
    let weekday = ((days_before(year) - 1).rem_euclid(7) + 6) % 7 + 1;
    (year as u32) << 13 | 1 << 4 | u32::from(common) << 3 | weekday as u32
}

/// `local_time + 0.1 s`, as `0x162a9a0` and `0x16290d0` compute it.
/// Inside a leap second the addition stays there unless it reaches 2e9 ns.
/// A carry past midnight advances the date. A date past 262142-12-31
/// gives [`CLOCK_MAX`].
fn shifted_local_time(clock: Clock) -> Clock {
    const NANOS: i64 = 1_000_000_000;
    let mut date = clock_word(&clock, 0);
    let mut seconds = i64::from(clock_word(&clock, 1));
    let mut nanos = i64::from(clock_word(&clock, 2));
    if nanos >= NANOS {
        if nanos < 2 * NANOS - LOCAL_TIME_SHIFT_NANOS {
            let mut out = clock;
            out[8..].copy_from_slice(&((nanos + LOCAL_TIME_SHIFT_NANOS) as u32).to_le_bytes());
            return out;
        }
        nanos -= NANOS;
    }
    nanos += LOCAL_TIME_SHIFT_NANOS;
    if nanos >= NANOS {
        nanos -= NANOS;
        seconds += 1;
    }
    if seconds >= 86_400 {
        seconds -= 86_400;
        let ordinal = date >> 4 & 0x1ff;
        let leap = date & 8 == 0;
        let year = i64::from(date as i32 >> 13);
        if ordinal < 365 + u32::from(leap) {
            date += 1 << 4;
        } else if year < 262_142 {
            date = first_day_of(year + 1);
        } else {
            return CLOCK_MAX;
        }
    }
    let mut out = [0u8; 12];
    out[..4].copy_from_slice(&date.to_le_bytes());
    out[4..8].copy_from_slice(&(seconds as u32).to_le_bytes());
    out[8..].copy_from_slice(&(nanos as u32).to_le_bytes());
    out
}

/// Exchange fields that `0x2c02dd0` reads besides the state step's inputs.
#[derive(Clone, Copy, Debug)]
pub struct ExchangeView<'a> {
    /// `bridge2_withdraw_fee` (+0x4c0) of each 0x510-byte Clearinghouse in
    /// the vector at Exchange +0x7c8 (length +0x7d0), in perp DEX order.
    /// Only index 0 is read.
    pub perp_dex_withdraw_fees: &'a [u64],
    /// The 12 bytes at Exchange +0x60/+0x68. They are passed to the state
    /// step (R9) and read again for the sink.
    pub time: [u8; 12],
}

/// `0x2c02dd0`. `state_step` stands for `0x44d7b10` and returns its 112-byte
/// result image. The image is consumed as follows:
///
/// - Words other than 0x1a2 are forwarded with all 112 bytes
///   (`0x2c02fa9..0x2c02ff9`).
/// - 0x1a2 with byte 2 other than 1 is success without an event.
/// - 0x1a2 with byte 2 equal to 1 records the update. Its hash is image
///   bytes 3..35, not the input.
///
/// Success writes only the 0x1a2 word. A missing perp DEX 0 panics with
/// [`MISSING_PERP_DEX_PANIC`], but only on the decision path.
pub fn vote_eth_finalized_withdrawal(
    input: &[u8; 88],
    exchange: &ExchangeView<'_>,
    state_step: impl FnOnce(&[u8; 12]) -> [u8; 112],
    sink: &mut impl LedgerSink,
) -> Result<(), WithdrawalEntryError> {
    let amount = u64::from_le_bytes(input[40..48].try_into().unwrap());
    if amount >= AMOUNT_LIMIT {
        return Err(WithdrawalEntryError::AmountOutOfRange(amount));
    }
    let result = state_step(&exchange.time);
    record_decision(input, amount, exchange, result, sink)
}

fn record_decision(
    input: &[u8; 88],
    amount: u64,
    exchange: &ExchangeView<'_>,
    result: [u8; 112],
    sink: &mut impl LedgerSink,
) -> Result<(), WithdrawalEntryError> {
    if result[..2] != BRIDGE2_OK_DISCRIMINANT.to_le_bytes() {
        return Err(WithdrawalEntryError::Forwarded(result));
    }
    if result[2] != 1 {
        return Ok(());
    }
    let fee = exchange
        .perp_dex_withdraw_fees
        .first()
        .copied()
        .ok_or(InvalidPerpDex)
        .unwrap();
    // cvtsi2sd on an amount already below 2^63, then the unsigned u64
    // conversion of the fee (0x451210/0x450170); both divided by 1e6.
    let delta = LedgerDelta::Withdraw {
        usdc: amount as f64 / USD_SCALE,
        nonce: u64::from_le_bytes(input[32..40].try_into().unwrap()),
        fee: fee as f64 / USD_SCALE,
    };
    let users = vec![<[u8; 20]>::try_from(&input[48..68]).unwrap()];
    let hash: [u8; 32] = result[3..35].try_into().unwrap();
    sink.record(users, &exchange.time, &hash, delta);
    Ok(())
}

/// Logical owner fields at +0x80, +0xb8 and +0x1a0 for singleton requests.
/// Only insertions that reached AfterAggregateStore are in scope.
pub struct FreshWithdrawalState {
    pub pending: crate::WithdrawalMutationState,
    pub tracker: crate::raw_signature_tracker::RawSignatureTracker,
    pub finished: crate::state::FinishedWithdrawals,
}

impl FreshWithdrawalState {
    /// Follow the action through the vote, both removals, time store and sink.
    /// The two identical amount gates collapse into the one in the lookup.
    /// The lookup callback supplies the 0x36ca5b0 image. Missing requests
    /// expose only their known error word. A missing DEX on a decision
    /// panics after the owner mutations. The vote step is diagnostic.
    pub fn finalize(
        &mut self,
        input: &[u8; 88],
        exchange: &ExchangeView<'_>,
        lookup: impl FnOnce() -> [u8; 112],
        authority: &impl crate::raw_signature_tracker::VoteAuthority,
        sink: &mut impl LedgerSink,
    ) -> Result<crate::raw_signature_tracker::VoteStep, crate::state::WithdrawalLookupError> {
        let handoff = crate::state::lookup_fresh_withdrawal(&self.pending, input, lookup)?;
        let mut result = [0; 112];
        let step = handoff.vote_and_finish(
            &mut self.tracker,
            authority,
            |key| {
                self.pending.requests.remove(key);
            },
            |key| {
                let Ok(()) = self.finished.put(key, exchange.time, &mut [0; 12]);
            },
            &mut result,
        );
        let amount = u64::from_le_bytes(input[40..48].try_into().unwrap());
        record_decision(input, amount, exchange, result, sink)
            .map_err(crate::state::WithdrawalLookupError::Entry)?;
        Ok(step)
    }
}

/// Materialize the action return from a fresh finalization. Supply the
/// initialized pre-call state scratch (rsp+0x50 at 0x2c02e38) separately
/// from the caller's output. Inactive bytes have no semantic value.
pub fn write_finalization_result(
    result: &Result<crate::raw_signature_tracker::VoteStep, crate::state::WithdrawalLookupError>,
    mut state_scratch: [u8; 112],
    output: &mut [u8; 112],
) {
    use crate::state::WithdrawalLookupError;
    match result {
        Ok(_) => output[..2].copy_from_slice(&BRIDGE2_OK_DISCRIMINANT.to_le_bytes()),
        // The outer amount check returns before the state call.
        Err(error @ WithdrawalLookupError::Entry(WithdrawalEntryError::AmountOutOfRange(_))) => {
            error.write_result(output);
        }
        Err(error) => {
            // Even a two-byte request miss is copied in full at 0x2c02fa9.
            error.write_result(&mut state_scratch);
            *output = state_scratch;
        }
    }
}
