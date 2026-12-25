//! Node #115 `l1/src/abci/state.rs` checkpoint restore, loader handoff, freeze-height
//! invariant, and block-state progression.
//!
//! Binary anchors (`RE-009-node115-abci-crate-map`, `RE-009-node115-db-hub-routing-and-abci-schema`):
//! - `0x3c12800..0x3c12af5` (`state.rs:76..82`): persisted height verification `[S+0x28]`
//! - `0x3c13520..0x3c13609` (`state.rs:123:37`): loader handoff tag `1` (`0x3c1353b`)
//! - `0x26a2c80..0x26a326e` (`state.rs:151`): `/dev/null` skip + `.rmp` vs pretty-JSON serialization
//! - `0x22ed1f0..0x22ed70a` (`state.rs:201`): periodic state save and link warning
//! - `0x22ec9b0..0x22ed1ec` (`state.rs:460`): action success status `0x1a2` (`0x22ec9c9`)

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;

pub mod diagnostic;
pub mod expected;
pub mod named_checkpoint;
pub mod named_checkpoint_typed;
pub mod read;
mod publication;
pub use publication::{SnapshotPublisher, publish_snapshot};
pub mod restore;
pub mod save_link;
pub mod state_accounts;
pub mod state_file;
pub mod state_file_inputs;
mod state_file_inputs_books;
mod state_file_inputs_delayer;
mod state_file_inputs_exchange;
mod state_file_inputs_locus;
mod state_file_inputs_votes;
mod state_file_inputs_vtg;
pub mod state_gas_auctions;
pub mod state_guards;
pub mod state_maps;
pub mod state_misc;
pub mod state_records;
pub mod state_scalars;
pub mod state_times;
pub mod state_trackers;
pub mod state_ust;
pub mod state_vaults;
pub mod state_votes;

use node115_db::db_home::find_checkpoint;

pub use node115_checkpoint_clock_text::{CheckpointClocks, ClockWords};
use node115_checkpoint_clock_text::read_compact_checkpoint_clocks;

use crate::actions::ActionState;
use crate::lt_hash::{LT_HASH_BYTES, LtHash, LtHashes};

pub use node115_abci_checkpoint_replay_fixture::{
    ReplayInitializer, RestoreError, RestoredState, restore_checkpoint,
};

/// Action execution success code checked at `0x22ec9c9` (`state.rs:460`).
pub const ACTION_SUCCESS_CODE: u16 = 0x1a2;

/// Loader handoff tag checked at `0x3c1353b` (`state.rs:123:37`).
pub const LOADER_HANDOFF_TAG: u64 = 1;

/// No-op checkpoint sink path checked at `0x26a2ce4` (`0x6c756e2f7665642f` + `'l'`).
pub const CHECKPOINT_DEV_NULL_PATH: &str = "/dev/null";

/// Extension selecting MessagePack serialization at `0x26a2da4` (`.rodata 0x4659e5`).
pub const CHECKPOINT_RMP_EXTENSION: &str = "rmp";

/// Initial `Vec<u8>` capacity for pretty-JSON fallback at `0x26a2e1b` (`mov edi, 0x80`).
pub const CHECKPOINT_JSON_INITIAL_CAPACITY: usize = 0x80;

/// Two-space pretty-JSON indentation literal at `0x26a2e4b` (`.rodata 0x5f3cc0`).
pub const CHECKPOINT_JSON_INDENT: &str = "  ";

/// Initial output capacity in all four named MessagePack wrappers.
/// At 0x4e4b89a and 0x26a2856 the Vec starts as (0, 1, 0). The separate
/// serializer options are recorded in [`named_checkpoint::STATE_RMP_OPTIONS`].
pub const STATE_SERIALIZE_BUF_CAPACITY: usize = 0;

/// Nanoseconds-per-second divisor proven at `0x26a2979` (`.rodata 0x458d50` = `1e9_f64`).
pub const ELAPSED_NANOS_PER_SEC: f64 = 1_000_000_000.0;

/// Convert elapsed wall-clock nanoseconds to finite seconds matching `0x26a2979..0x26a2985`:
/// divides by `1e9` (`0x458d50`) and rejects non-finite (`>= f64::INFINITY` at `0x459010`).
pub fn elapsed_secs_from_nanos(elapsed_nanos: f64) -> Option<f64> {
    if !elapsed_nanos.is_finite() || elapsed_nanos < 0.0 {
        return None;
    }
    let secs = elapsed_nanos / ELAPSED_NANOS_PER_SEC;
    if secs.is_finite() { Some(secs) } else { None }
}

/// Error returned when zipped action/result slice lengths differ (`state.rs:340:21`,
/// `0x229b760` / `0x5618890` / `0x5618990`: `cmp rsi, rcx; jne assert_failed`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ZipLengthMismatchError {
    pub left_len: usize,
    pub right_len: usize,
}

/// Checked zip enforcing exact `left.len() == right.len()` matching `l1/src/abci/state.rs:340:21`.
pub fn zip_exact_slices<'a, A, B>(
    left: &'a [A],
    right: &'a [B],
) -> Result<Vec<(&'a A, &'a B)>, ZipLengthMismatchError> {
    if left.len() != right.len() {
        return Err(ZipLengthMismatchError {
            left_len: left.len(),
            right_len: right.len(),
        });
    }
    Ok(left.iter().zip(right.iter()).collect())
}

/// Required restored chain for the selected replay path. The guard compares
/// the Locus `chn` byte at state +0xb9a (expanded layout +0x170a) with tag 3.
pub const REQUIRED_REPLAY_CHAIN: node115_chain_name_codec::ChainName =
    node115_chain_name_codec::ChainName::Mainnet;

/// Historical name for the raw chain tag accepted by the selected replay path.
pub const REQUIRED_FEATURE_VERSION: u8 = REQUIRED_REPLAY_CHAIN.tag();

/// Ordered pre-execution guard errors proven in `AbciEngine::apply_block` (`0x5a04ec3..0x5a04f59`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplyBlockPreconditionError {
    /// `[S + 0x10e8] == Some(hf)` with `hf < [S + 0x28]` (`0x5a04ede -> 0x5a062d4`).
    HardforkHeightBelowCurrent {
        hardfork_height: u64,
        current_height: u64,
    },
    /// `[S + 0x10e8] == Some(hf)` with `hf == [S + 0x28]` (`0x5a04ee4 -> 0x5a06235`: `!self.state.is_frozen()`).
    StateFrozen { height: u64 },
    /// `round <= parent_round` (`0x5a04eea..0x5a04eed -> 0x5a0621d`: `round > parent_round`).
    NonAdvancingRound { parent_round: u64, round: u64 },
    /// `[S + 0x30] != parent_round` (`0x5a04ef3..0x5a04eff -> 0x5a0624a`).
    ParentRoundMismatch {
        state_round: u64,
        block_parent_round: u64,
    },
    /// 128-bit `[S + 0x18..+0x28] != block_parent_time` (`0x5a04f05..0x5a04f23 -> 0x5a0626d`).
    ParentTimeMismatch {
        state_time: (u64, u64),
        block_parent_time: (u64, u64),
    },
    /// Header action count `!=` payload action count (`0x5a04f29..0x5a04f4c -> 0x5a06290`).
    ActionCountMismatch {
        header_actions: u64,
        payload_actions: u64,
    },
    /// Restored chain tag differs from Mainnet (legacy variant name).
    FeatureVersionMismatch { expected: u8, actual: u8 },
}

/// Checkpoint serialization dispatch proven in `l1/src/abci/state.rs:151` (`0x26a2c80..0x26a326e`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckpointFormat {
    SkipDevNull,
    MessagePackRmp,
    PrettyJson,
}

/// Classify a checkpoint output path identically to `0x26a2cda..0x26a2db7`:
/// - exactly the raw spelling `"/dev/null"` -> `SkipDevNull`
/// - final extension equal to `"rmp"` ignoring ASCII case -> `MessagePackRmp`
/// - everything else (including `".."` or missing/other extension) -> `PrettyJson`
pub fn classify_checkpoint_path(path: &Path) -> CheckpointFormat {
    if path.as_os_str() == CHECKPOINT_DEV_NULL_PATH {
        return CheckpointFormat::SkipDevNull;
    }
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case(CHECKPOINT_RMP_EXTENSION))
    {
        CheckpointFormat::MessagePackRmp
    } else {
        CheckpointFormat::PrettyJson
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FreezeHeightError {
    FreezeHeightBelowCurrent {
        freeze_height: u64,
        current_height: u64,
    },
}

/// Hardfork version mismatch error proven in `0x595aff0..0x595b1a0` (`.rodata 0x431d7a`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HardforkVersionError {
    pub state_version: u64,
    pub expected_version: u64,
}

impl fmt::Display for HardforkVersionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unexpected state hardfork version: {}, expected hardfork version: {}",
            self.state_version, self.expected_version
        )
    }
}

/// Logical failure stages of the startup check. Both native callers take
/// the same nonzero return edge, regardless of the source of the error.
#[derive(Debug, PartialEq, Eq)]
pub enum StartupVersionError<E> {
    Metadata(E),
    ExpectedVersion(E),
    Mismatch(HardforkVersionError),
}

impl<E: fmt::Display> fmt::Display for StartupVersionError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("failed to validate hardfork version: ")?;
        match self {
            Self::Metadata(error) | Self::ExpectedVersion(error) => error.fmt(f),
            Self::Mismatch(error) => error.fmt(f),
        }
    }
}

/// Check the state word supplied by the startup future (+0x18) before
/// releasing its result. Unlike snapshot upgrade admission, equality is
/// required. The metadata reader and version resolver stay caller-supplied.
///
/// At 0x595b060 a failed metadata read bypasses resolution. The resolver
/// receives the caller byte and a zero flag (0x595b0d4..0x595b0e7).
/// Its success word at result +0x30 is the second formatting argument.
pub fn validate_startup_hardfork<M, E>(
    state_version: u64,
    selector: u8,
    read_metadata: impl FnOnce() -> Result<M, E>,
    resolve: impl FnOnce(&M, u8, u64) -> Result<u64, E>,
) -> Result<(), StartupVersionError<E>> {
    let metadata = read_metadata().map_err(StartupVersionError::Metadata)?;
    let expected = resolve(&metadata, selector, 0).map_err(StartupVersionError::ExpectedVersion)?;
    validate_hardfork_version(state_version, expected).map_err(StartupVersionError::Mismatch)
}

/// Enforces `state_version == expected_version` matching `0x595b0fa..0x595b146`:
/// `"unexpected state hardfork version: {state}, expected hardfork version: {expected}"`.
pub fn validate_hardfork_version(
    state_version: u64,
    expected_version: u64,
) -> Result<(), HardforkVersionError> {
    if state_version != expected_version {
        return Err(HardforkVersionError {
            state_version,
            expected_version,
        });
    }
    Ok(())
}

/// Error of `0x15a20a0..0x15a37fe`, which the time lock alerter `0x5a35f50` calls
/// for a release on the server. #115 does not use it for its own state
/// (`0x15a2219..0x15a221d` and `0x15a2ae9..0x15a2aed`: `cmp [r15+0x10], rax; ja`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StateHardforkNewerError {
    pub state_version: u64,
    pub binary_version: u64,
}

impl fmt::Display for StateHardforkNewerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "state hardfork version {} is newer than binary hardfork version {}",
            self.state_version, self.binary_version
        )
    }
}

/// Enforces `state_version <= binary_version` matching `0x15a2219`/`0x15a2ae9` (`ja` rejects
/// snapshots produced by a newer hardfork while allowing equal or older upgradeable snapshots).
pub const fn validate_state_hardfork_not_newer(
    state_version: u64,
    binary_version: u64,
) -> Result<(), StateHardforkNewerError> {
    if state_version > binary_version {
        Err(StateHardforkNewerError {
            state_version,
            binary_version,
        })
    } else {
        Ok(())
    }
}

/// Self-contained persistent ABCI checkpoint bundle stored under `<db_home>/checkpoint/<height>/`
/// containing state metadata (`abci_state_meta.json`), `lt_hashes.json`, and `CHECKPOINT_COMPLETE`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AbciCheckpointBundle {
    pub height: u64,
    pub round: u64,
    pub hardfork_version: u64,
    pub hardfork_height: Option<u64>,
    pub lt_hashes: LtHashes,
}

#[derive(Debug)]
pub enum CheckpointBundleError {
    Io(io::Error),
    MissingCompleteMarker,
    CorruptPayload(&'static str),
    StateHardforkNewer(StateHardforkNewerError),
}

impl From<io::Error> for CheckpointBundleError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl AbciCheckpointBundle {
    /// Atomically persist metadata + `lt_hashes.json` + `CHECKPOINT_COMPLETE` into `checkpoint_dir`.
    pub fn save_to_checkpoint_dir(&self, checkpoint_dir: &Path) -> io::Result<()> {
        fs::create_dir_all(checkpoint_dir)?;
        // A previous completed save must not make a partially overwritten bundle loadable.
        match fs::remove_file(checkpoint_dir.join("CHECKPOINT_COMPLETE")) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        let hf_height_json = match self.hardfork_height {
            Some(h) => h.to_string(),
            None => "null".to_string(),
        };
        let meta = format!(
            "{{\"height\":{},\"round\":{},\"hardfork_version\":{},\"hardfork_height\":{}}}\n",
            self.height, self.round, self.hardfork_version, hf_height_json
        );
        write_atomic(
            &checkpoint_dir.join("abci_state_meta.json"),
            meta.as_bytes(),
        )?;
        let lt_json = format!(
            "{{\"accounts_hash\":{},\"contracts_hash\":{},\"storage_hash\":{}}}\n",
            encode_lt_hash_json(&self.lt_hashes.accounts_hash),
            encode_lt_hash_json(&self.lt_hashes.contracts_hash),
            encode_lt_hash_json(&self.lt_hashes.storage_hash),
        );
        write_atomic(&checkpoint_dir.join("lt_hashes.json"), lt_json.as_bytes())?;
        write_atomic(&checkpoint_dir.join("CHECKPOINT_COMPLETE"), b"")?;
        Ok(())
    }

    /// Load and validate a checkpoint bundle, enforcing `CHECKPOINT_COMPLETE` and
    /// `validate_state_hardfork_not_newer(state.hardfork_version, binary_hardfork_version)`.
    pub fn load_from_checkpoint_dir(
        checkpoint_dir: &Path,
        binary_hardfork_version: u64,
    ) -> Result<Self, CheckpointBundleError> {
        if !checkpoint_dir.join("CHECKPOINT_COMPLETE").is_file() {
            return Err(CheckpointBundleError::MissingCompleteMarker);
        }
        let meta_str = fs::read_to_string(checkpoint_dir.join("abci_state_meta.json"))?;
        let meta = parse_meta_json(&meta_str).map_err(CheckpointBundleError::CorruptPayload)?;
        validate_state_hardfork_not_newer(meta.hardfork_version, binary_hardfork_version)
            .map_err(CheckpointBundleError::StateHardforkNewer)?;
        let (height, round, hardfork_version, hardfork_height) = (
            meta.height,
            meta.round,
            meta.hardfork_version,
            meta.hardfork_height,
        );

        let sidecar = fs::read(checkpoint_dir.join("lt_hashes.json"))?;
        let accounts_hash = crate::lt_hash_sidecar::parse_section(&sidecar, b"accounts_hash")
            .ok_or(CheckpointBundleError::CorruptPayload("accounts_hash"))?;
        let contracts_hash = crate::lt_hash_sidecar::parse_section(&sidecar, b"contracts_hash")
            .ok_or(CheckpointBundleError::CorruptPayload("contracts_hash"))?;
        let storage_hash = crate::lt_hash_sidecar::parse_section(&sidecar, b"storage_hash")
            .ok_or(CheckpointBundleError::CorruptPayload("storage_hash"))?;

        Ok(Self {
            height,
            round,
            hardfork_version,
            hardfork_height,
            lt_hashes: LtHashes {
                accounts_hash,
                contracts_hash,
                storage_hash,
            },
        })
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = File::create(&tmp)?;
    let res = (|| -> io::Result<()> {
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn encode_lt_hash_json(h: &LtHash) -> String {
    let mut hex = String::with_capacity(LT_HASH_BYTES * 2);
    for &b in &h.hash {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        hex.push(HEX[(b >> 4) as usize] as char);
        hex.push(HEX[(b & 0x0f) as usize] as char);
    }
    format!(
        "{{\"n_elements\":{},\"n_bytes\":{},\"hash\":\"0x{}\"}}",
        h.n_elements, h.n_bytes, hex
    )
}

struct ParsedMeta {
    height: u64,
    round: u64,
    hardfork_version: u64,
    hardfork_height: Option<u64>,
}

enum MetaField {
    Height,
    Round,
    HardforkVersion,
    HardforkHeight,
}

fn skip_json_ws(src: &str) -> &str {
    src.trim_start_matches([' ', '\t', '\n', '\r'])
}

fn json_value_ended(rest: &str) -> bool {
    let rest = skip_json_ws(rest);
    rest.starts_with(',') || rest.starts_with('}')
}

fn parse_unsigned_prefix(rest: &str) -> Option<(u64, &str)> {
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    let digits = &rest[..end];
    if digits.is_empty()
        || (digits.len() > 1 && digits.starts_with('0'))
        || !json_value_ended(&rest[end..])
    {
        return None;
    }
    Some((digits.parse().ok()?, &rest[end..]))
}

fn parse_meta_json(src: &str) -> Result<ParsedMeta, &'static str> {
    let mut rest = skip_json_ws(src)
        .strip_prefix('{')
        .ok_or("abci_state_meta")?;
    let mut height: Option<u64> = None;
    let mut round: Option<u64> = None;
    let mut hardfork_version: Option<u64> = None;
    let mut hardfork_height: Option<Option<u64>> = None;

    rest = skip_json_ws(rest);
    if rest.starts_with('}') {
        return Err("height");
    }

    loop {
        rest = skip_json_ws(rest);
        let after_quote = rest.strip_prefix('"').ok_or("abci_state_meta")?;
        let mut cursor = 0;
        let mut scratch = Vec::new();
        let field = match node115_json_string_scanner::scan(
            after_quote.as_bytes(),
            &mut cursor,
            &mut scratch,
        )
        .map_err(|_| "abci_state_meta")?
        {
            node115_json_string_scanner::Output::Borrowed(b)
            | node115_json_string_scanner::Output::Scratch(b) => {
                match std::str::from_utf8(b).map_err(|_| "abci_state_meta")? {
                    "height" => MetaField::Height,
                    "round" => MetaField::Round,
                    "hardfork_version" => MetaField::HardforkVersion,
                    "hardfork_height" => MetaField::HardforkHeight,
                    _ => return Err("abci_state_meta"),
                }
            }
        };
        rest = skip_json_ws(&after_quote[cursor..])
            .strip_prefix(':')
            .ok_or("abci_state_meta")?;
        rest = skip_json_ws(rest);

        match field {
            MetaField::Height => {
                if height.is_some() {
                    return Err("height");
                }
                let (v, tail) = parse_unsigned_prefix(rest).ok_or("height")?;
                height = Some(v);
                rest = tail;
            }
            MetaField::Round => {
                if round.is_some() {
                    return Err("round");
                }
                let (v, tail) = parse_unsigned_prefix(rest).ok_or("round")?;
                round = Some(v);
                rest = tail;
            }
            MetaField::HardforkVersion => {
                if hardfork_version.is_some() {
                    return Err("hardfork_version");
                }
                let (v, tail) = parse_unsigned_prefix(rest).ok_or("hardfork_version")?;
                hardfork_version = Some(v);
                rest = tail;
            }
            MetaField::HardforkHeight => {
                if hardfork_height.is_some() {
                    return Err("hardfork_height");
                }
                if let Some(tail) = rest.strip_prefix("null") {
                    if !json_value_ended(tail) {
                        return Err("hardfork_height");
                    }
                    hardfork_height = Some(None);
                    rest = tail;
                } else {
                    let (v, tail) = parse_unsigned_prefix(rest).ok_or("hardfork_height")?;
                    hardfork_height = Some(Some(v));
                    rest = tail;
                }
            }
        }

        rest = skip_json_ws(rest);
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma;
            continue;
        }
        if let Some(after_close) = rest.strip_prefix('}') {
            if !skip_json_ws(after_close).is_empty() {
                return Err("abci_state_meta");
            }
            break;
        }
        return Err("abci_state_meta");
    }

    Ok(ParsedMeta {
        height: height.ok_or("height")?,
        round: round.ok_or("round")?,
        hardfork_version: hardfork_version.ok_or("hardfork_version")?,
        hardfork_height: hardfork_height.ok_or("hardfork_height")?,
    })
}

/// Local freeze-height check. The periodic save FDE at 0x22ed1f0 logs a link instead.
/// `freeze_height >= current_height`.
pub fn validate_freeze_height(
    freeze_height: u64,
    current_height: u64,
) -> Result<(), FreezeHeightError> {
    if freeze_height < current_height {
        return Err(FreezeHeightError::FreezeHeightBelowCurrent {
            freeze_height,
            current_height,
        });
    }
    Ok(())
}

const COMPACT_STATE_BYTES: usize = 0x42c8;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PostRestoreImageError {
    WrongSize { actual: usize },
    InvalidFreezeTag { tag: u32 },
    Checkpoint(RestoreError),
}

/// Compact Exchange slot 33, at +0x4198 and +0x41a0.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BeginBlockGuard {
    pub bucket_millis: u64,
    pub last_bucket: u64,
}

impl BeginBlockGuard {
    /// The incoming clock is used even if it did not replace the context clock.
    /// A zero divisor cannot complete either DIV at 0x54839e1 or 0x5483b17.
    /// Return whether the new bucket triggers the helper at 0x5483a78.
    pub(crate) fn advance(&mut self, incoming: ClockWords) -> Option<bool> {
        // 0x5483924..0x54839c8. Count Gregorian days through the preceding
        // year, then add the one-based ordinal. The low four flags are ignored.
        let years = i64::from((incoming.date_word as i32) >> 13) - 1;
        let ordinal = i64::from((incoming.date_word >> 4) & 0x1ff);
        let days = 365 * years + years.div_euclid(4) - years.div_euclid(100)
            + years.div_euclid(400)
            + ordinal
            - 719_163;
        let seconds = days * 86_400 + i64::from(incoming.seconds);
        let millis = (seconds * 1_000 + i64::from(incoming.nanos / 1_000_000)).max(0);
        let bucket = (millis as u64).checked_div(self.bucket_millis)?;
        // Both unsigned comparisons converge on the store at 0x54839f0.
        let advanced = bucket > self.last_bucket;
        if advanced {
            self.last_bucket = bucket;
        }
        Some(advanced)
    }
}

/// Checked wrapper around `RestoredState` supporting saturating height advance (`0x54838d3..0x54838f1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AbciState {
    pub inner: RestoredState,
    pub hardfork_height: Option<u64>,
    pub periodic_root_cadence: u64,
    pub actions: ActionState,
    /// Absent in legacy fixtures providing only a height, round and pair.
    pub clocks: Option<CheckpointClocks>,
    pub begin_block_logic_guard: Option<BeginBlockGuard>,
    /// Raw Locus chn from compact state. Synthetic fixtures supply it at admission.
    pub(crate) restored_chain_tag: Option<u8>,
}

impl AbciState {
    pub fn new(
        restored: RestoredState,
        periodic_root_cadence: u64,
        hardfork_height: Option<u64>,
    ) -> Self {
        Self {
            inner: restored,
            hardfork_height,
            periodic_root_cadence,
            actions: ActionState::default(),
            clocks: None,
            begin_block_logic_guard: None,
            restored_chain_tag: None,
        }
    }

    /// Initialize replay from a caller-pinned compact image after local startup.
    /// The two pair words have already been materialized and are copied as-is.
    pub fn from_post_restore_image(
        checkpoints_dir: &Path,
        requested_height: u64,
        image: &[u8],
    ) -> Result<Self, PostRestoreImageError> {
        if image.len() != COMPACT_STATE_BYTES {
            return Err(PostRestoreImageError::WrongSize { actual: image.len() });
        }
        let word = |offset: usize| u64::from_le_bytes(image[offset..][..8].try_into().unwrap());
        let height = word(0x28);
        if height != requested_height {
            return Err(PostRestoreImageError::Checkpoint(RestoreError::HeightMismatch {
                requested: requested_height,
                persisted: height,
            }));
        }
        let tag = u32::from_le_bytes(image[0x10e8..0x10ec].try_into().unwrap());
        let hardfork_height = match tag {
            0 => None,
            1 => Some(word(0x10f0)),
            _ => return Err(PostRestoreImageError::InvalidFreezeTag { tag }),
        };
        let candidate = find_checkpoint(checkpoints_dir, requested_height).ok_or(
            PostRestoreImageError::Checkpoint(RestoreError::CheckpointNotFound { requested_height }),
        )?;
        let round = word(0x30);
        let mut state = Self::new(
            RestoredState {
                checkpoint_path: candidate.path,
                height,
                round,
                loader_seq: word(0x18),
                copied_round: word(0x20),
                replay_initializer: ReplayInitializer {
                    initial_height: height,
                    initial_round: round,
                },
            },
            word(0x39c8),
            hardfork_height,
        );
        state.restored_chain_tag = Some(image[0xb9a]);
        state.begin_block_logic_guard = Some(BeginBlockGuard {
            bucket_millis: word(0x4198),
            last_bucket: word(0x41a0),
        });
        state.actions = ActionState {
            index_tag: word(0),
            index: word(8),
            checks: word(0xb40),
            successful_checks: word(0xb48),
        };
        let [current, previous] = read_compact_checkpoint_clocks(image, height)
            .expect("compact size and restored height checked above")
            .map(|[date_word, seconds, nanos]| ClockWords { date_word, seconds, nanos });
        state.clocks = Some(CheckpointClocks { current, previous });
        Ok(state)
    }

    pub fn height(&self) -> u64 {
        self.inner.height
    }

    pub fn round(&self) -> u64 {
        self.inner.round
    }

    /// Advance `[S + 0x28]` with saturation (`0x54838d3..0x54838e5`) and store new round `[S + 0x30]`.
    pub fn advance_block(&mut self, new_round: u64) {
        self.inner.height = self.inner.height.saturating_add(1);
        self.inner.round = new_round;
        self.actions.begin();
    }

    pub fn check_freeze_height(&self, freeze_height: u64) -> Result<(), FreezeHeightError> {
        validate_freeze_height(freeze_height, self.inner.height)
    }

    /// Exact `self.state.is_frozen()` predicate proven at `0x5a04ec3..0x5a04ee4`:
    /// frozen when `hardfork_height == Some(current_height)`.
    pub fn is_frozen(&self) -> bool {
        self.hardfork_height == Some(self.inner.height)
    }

    /// Evaluates all 6 ordered pre-execution guards proven at `0x5a04ec3..0x5a04f59`.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_apply_preconditions(
        &self,
        parent_round: u64,
        round: u64,
        state_time: (u64, u64),
        block_parent_time: (u64, u64),
        header_actions: u64,
        payload_actions: u64,
        restored_chain_tag: u8,
    ) -> Result<(), ApplyBlockPreconditionError> {
        if let Some(hf) = self.hardfork_height {
            if hf < self.inner.height {
                return Err(ApplyBlockPreconditionError::HardforkHeightBelowCurrent {
                    hardfork_height: hf,
                    current_height: self.inner.height,
                });
            }
            if hf == self.inner.height {
                return Err(ApplyBlockPreconditionError::StateFrozen {
                    height: self.inner.height,
                });
            }
        }
        if round <= parent_round {
            return Err(ApplyBlockPreconditionError::NonAdvancingRound {
                parent_round,
                round,
            });
        }
        if self.inner.round != parent_round {
            return Err(ApplyBlockPreconditionError::ParentRoundMismatch {
                state_round: self.inner.round,
                block_parent_round: parent_round,
            });
        }
        if state_time != block_parent_time {
            return Err(ApplyBlockPreconditionError::ParentTimeMismatch {
                state_time,
                block_parent_time,
            });
        }
        if header_actions != payload_actions {
            return Err(ApplyBlockPreconditionError::ActionCountMismatch {
                header_actions,
                payload_actions,
            });
        }
        let restored_chain_tag = self.restored_chain_tag.unwrap_or(restored_chain_tag);
        if restored_chain_tag != REQUIRED_REPLAY_CHAIN.tag() {
            return Err(ApplyBlockPreconditionError::FeatureVersionMismatch {
                expected: REQUIRED_REPLAY_CHAIN.tag(),
                actual: restored_chain_tag,
            });
        }
        Ok(())
    }
}
