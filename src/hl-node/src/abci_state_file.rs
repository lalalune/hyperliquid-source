//! Open a #115 `abci_state` file given to `check-reachability` or `translate-abci-state`.
//!
//! #115 chooses the MessagePack decoder when the file name ends in `.rmp`
//! (0x422e4f7, [`CheckpointFormat::from_resolution`]) and otherwise the JSON
//! decoder. This node frames a MessagePack file into its 58 Exchange fields
//! and 16 Locus fields ([`read_state_file`]), rejecting or defaulting absent
//! fields as #115 does (`RE-012-i11358-state-file-absent-fields`), and reads
//! twelve scalar Exchange fields with the rules #115's map reader follows
//! ([`read_scalars`], `RE-012-i11358-state-file-scalars`) and its three
//! `Time` fields ([`read_times`], `RE-012-i11358-state-file-times`) and its
//! seven guard records ([`read_guards`], `RE-012-i11358-state-file-guards`) and its
//! three gas auctions ([`read_gas_auctions`], `RE-012-i11358-state-file-gas-auctions`)
//! and seven more records and address values ([`read_records`],
//! `RE-012-i11358-state-file-small-records`) and five address-keyed maps
//! ([`read_user_maps`], `RE-012-i11358-state-file-address-maps`), four
//! trackers ([`read_trackers`], `RE-012-i11358-state-file-trackers`), four
//! account fields ([`read_accounts`], `RE-012-i11358-state-file-accounts`), the
//! priority and signature trackers ([`read_votes`], `RE-012-i11358-state-file-votes`),
//! `msc` ([`read_misc`], `RE-012-i11358-state-file-misc`) and
//! the Locus `ust` rows ([`read_locus_ust`], `RE-012-i11358-state-file-locus-ust`);
//! a value #115 refuses is reported with its field.
//!
//! When a complete canonical #115 named MessagePack checkpoint is supplied
//! (`decode_named_checkpoint`, `RE-009-node115-abci-named-checkpoint`), this
//! module decodes all 58 Exchange and 16 Locus fields and projects all 59/59
//! root slots via [`Node115RootReport::from_state_file_extended_with_evm_lt_hashes`]
//! when a paired `lt_hashes.json` sidecar or native RocksDB `EvmState` shard is
//! present beside the file. Missing paired EVM `LtHashes` never fabricates zero
//! accumulators: `check-reachability` fails closed until slot 31 (`hyper_evm`)
//! can be reduced.

use std::path::Path;

use info_api::handler::InfoStateSnapshot;
use node115_abci::lt_hash::LtHashes;
use node115_abci::state::named_checkpoint_typed::{NamedCheckpoint, decode_named_checkpoint};
use node115_abci::state::restore::CheckpointFormat;
use node115_abci::state::state_accounts::read_accounts;
use node115_abci::state::state_file::{Layout, StateFile, read_state_file};
use node115_abci::state::state_gas_auctions::read_gas_auctions;
use node115_abci::state::state_guards::read_guards;
use node115_abci::state::state_maps::read_user_maps;
use node115_abci::state::state_misc::read_misc;
use node115_abci::state::state_records::read_records;
use node115_abci::state::state_scalars::read_scalars;
use node115_abci::state::state_times::read_times;
use node115_abci::state::state_trackers::read_trackers;
use node115_abci::state::state_ust::read_locus_ust;
use node115_abci::state::state_votes::read_votes;
use node115_db::rocks_db::RocksDbShard;
use node115_rocksdb_checkpoint::NativeShardKvStore;

use crate::checkpoint_root::{Node115RootReport, evm_db_lt_hashes};
use crate::multi_sig_users::MultiSigUsers;

/// Where the paired EVM `LtHashes` for slot 31 (`hyper_evm`) came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvmLtHashesSource {
    SidecarJson,
    RocksDbEvmState,
}

impl EvmLtHashesSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SidecarJson => "lt_hashes.json",
            Self::RocksDbEvmState => "EvmState",
        }
    }
}

/// Outcome of inspecting a #115 `.rmp` state file for `check-reachability`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReachabilityReport {
    /// Complete canonical #115 named checkpoint + paired EVM `LtHashes`: all
    /// 59/59 Exchange slots and 16/16 Locus children reduced to the #115 BLAKE3 root.
    Complete {
        summary: String,
        chain: &'static str,
        height: u64,
        round: u64,
        abci_root_hex: String,
        evm_source: EvmLtHashesSource,
    },
    /// Complete canonical #115 named checkpoint (58/59 Exchange slots and
    /// 16/16 Locus children decoded), but no paired `lt_hashes.json` or
    /// `EvmState` RocksDB shard was found for slot 31 (`hyper_evm`).
    MissingEvmLtHashes {
        summary: String,
        chain: &'static str,
        height: u64,
        round: u64,
    },
    /// File framed cleanly, but is not a complete canonical #115 named checkpoint.
    Incomplete { summary: String },
}

/// Metadata returned when translating a complete canonical #115 `.rmp` state file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TranslatedStateMeta {
    pub chain: &'static str,
    pub height: u64,
    pub round: u64,
    pub abci_root_hex: Option<String>,
    pub evm_source: Option<EvmLtHashesSource>,
}

/// Project exchangeStatus from one offline MessagePack checkpoint at the
/// snapshot's chain and height. This does not restore or advance the engine.
pub fn apply_exchange_status(bytes: &[u8], snapshot: &mut InfoStateSnapshot) -> Option<()> {
    let state = read_state_file(bytes).ok()?;
    if state.chain()? != snapshot.chain {
        return None;
    }
    let clocks = state.exchange_status_clocks()?;
    snapshot.apply_exchange_status_clocks(clocks.height, clocks.time, clocks.post_only_until_time)
}

fn read_rmp_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let name = path
        .file_name()
        .map(|n| n.as_encoded_bytes())
        .unwrap_or_default();
    if CheckpointFormat::from_resolution(9, name) != CheckpointFormat::Rmp {
        return Err(format!(
            "{}: #115 reads this name as JSON state; the JSON state reader is not reconstructed",
            path.display()
        ));
    }
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

// INFERRED #115 RE-012-peer-ingress. Call only after strict named admission.
// Use the same frame as the stake decoder. Reopening the file here could
// compare a different state if a checkpoint was replaced during startup.
pub(crate) fn paired_report(
    dir: &Path,
    state: &StateFile<'_>,
    height: u64,
    signed_receipt: bool,
) -> Result<(Node115RootReport, LtHashes), String> {
    let hashes = if signed_receipt {
        // The signed directory has its own mandatory sidecar and a
        // separate, height-specific shard checked by receipt::resume.
        evm_db_lt_hashes::read_lt_hashes_sidecar(dir)?
    } else {
        let (hashes, source) =
            paired_evm(dir)?.ok_or("missing lt_hashes.json or paired EvmState")?;
        // Only the inferred gossip admission adds a consistency check.
        // Preserve the #115 cache-first choice for offline inspection.
        if source == EvmLtHashesSource::SidecarJson
            && present(&dir.join(RocksDbShard::EvmState.dir_name()))?
            && read_native_evm(dir)? != hashes
        {
            return Err("lt_hashes.json disagrees with paired EvmState".to_owned());
        }
        hashes
    };
    let report =
        Node115RootReport::from_state_file_extended_with_evm_lt_hashes(state, Some(&hashes))
            .map_err(|e| format!("checkpoint projection failed: {e:?}"))?;
    if report.height() != height || report.missing_locus_children().next().is_some() {
        return Err("incomplete or inconsistent Locus projection".into());
    }
    // INFERRED #115 RE-012-peer-ingress. Keep exactly the records used
    // by this projection so resume cannot compare a second sidecar read.
    Ok((report, hashes))
}

fn discover_evm_lt_hashes(
    state_file: &Path,
) -> Result<Option<(LtHashes, EvmLtHashesSource)>, String> {
    let parent = state_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    paired_evm(parent)
}

/// INFERRED #115 RE-012-peer-ingress. Reuse the native row encoders for
/// both network pages and offline files. Every visible row must decode.
pub fn check_evm_row(
    key: &[u8],
    value: &[u8],
    hashes: Option<&mut LtHashes>,
) -> Result<(), String> {
    let (element, lane) = match key {
        [b'E', b'a', suffix @ ..] => (
            evm_db_lt_hashes::encode_account_row(suffix, value),
            hashes.map(|h| &mut h.accounts_hash),
        ),
        [b'E', b'c', suffix @ ..] => (
            evm_db_lt_hashes::encode_contract_row(suffix, value),
            hashes.map(|h| &mut h.contracts_hash),
        ),
        [b'E', b's', suffix @ ..] => (
            evm_db_lt_hashes::encode_storage_row(suffix, value),
            hashes.map(|h| &mut h.storage_hash),
        ),
        _ => (None, None),
    };
    let element = element.ok_or("unsupported EVM checkpoint row")?;
    if let Some(hash) = lane {
        hash.mix_in(&element);
    }
    Ok(())
}

// INFERRED #115 RE-012-peer-ingress. Fail on links and inspection errors.
fn present(path: &Path) -> Result<bool, String> {
    match path.symlink_metadata() {
        Ok(meta) if meta.is_symlink() => {
            Err(format!("linked checkpoint input: {}", path.display()))
        }
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

// INFERRED #115 RE-012-peer-ingress. Preserve the cache-first selection
// at 0x38c2756. The local reader rejects an invalid supplied cache.
fn paired_evm(parent: &Path) -> Result<Option<(LtHashes, EvmLtHashesSource)>, String> {
    let sidecar = parent.join("lt_hashes.json");
    if present(&sidecar)? {
        if !sidecar.is_file() {
            return Err("invalid lt_hashes.json file".to_owned());
        }
        let hashes = evm_db_lt_hashes::read_lt_hashes_sidecar(parent)?;
        return Ok(Some((hashes, EvmLtHashesSource::SidecarJson)));
    }
    if present(&parent.join(RocksDbShard::EvmState.dir_name()))? {
        return Ok(Some((
            read_native_evm(parent)?,
            EvmLtHashesSource::RocksDbEvmState,
        )));
    }
    Ok(None)
}

// INFERRED #115 RE-012-peer-ingress. Do not open an offline shard for writing.
fn read_native_evm(parent: &Path) -> Result<LtHashes, String> {
    let mut hashes = LtHashes::default();
    NativeShardKvStore::visit_evm_state(parent, |key, value| {
        check_evm_row(key, value, Some(&mut hashes)).map_err(std::io::Error::other)
    })
    .map_err(|e| {
        format!(
            "failed reading paired EvmState in {}: {e}",
            parent.display()
        )
    })?;
    Ok(hashes)
}

fn format_hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(66);
    out.push_str("0x");
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// What a #115 state file contains, as far as this node can read it.
pub fn frame(path: &Path) -> Result<String, String> {
    let bytes = read_rmp_bytes(path)?;
    let state = read_state_file(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(summary(&state, bytes.len()))
}

/// Inspect a #115 `.rmp` state file for `check-reachability`, decoding all 58
/// Exchange and 16 Locus fields and computing the 59-slot BLAKE3 ABCI root
/// whenever paired EVM `LtHashes` (`lt_hashes.json` or `EvmState` RocksDB) exist.
pub fn check_reachability(path: &Path) -> Result<ReachabilityReport, String> {
    let bytes = read_rmp_bytes(path)?;
    let state = read_state_file(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    let base_summary = summary(&state, bytes.len());
    let Ok(checkpoint) = decode_named_checkpoint(&bytes) else {
        return Ok(ReachabilityReport::Incomplete { summary: base_summary });
    };
    // INFERRED #115 RE-012-peer-ingress. Include the starting fork on
    // incomplete root reports without rereading the supplied checkpoint.
    let ctx = &checkpoint.locus.ctx;
    let base_summary = format!(
        "{base_summary} canonical_named=true height={} round={} fork_version={} fork_round={}",
        ctx.height, ctx.round, ctx.hardfork.version, ctx.hardfork.round
    );
    let paired_evm = discover_evm_lt_hashes(path)?;
    let report = Node115RootReport::from_state_file_extended_with_evm_lt_hashes(
        &state,
        paired_evm.as_ref().map(|(h, _)| h),
    )
    .map_err(|e| format!("{}: extended #115 root projection failed: {e:?}", path.display()))?;
    let chain = checkpoint.locus.chn.name();
    let height = checkpoint.locus.ctx.height;
    let round = checkpoint.locus.ctx.round;
    match paired_evm {
        Some((_, evm_source)) => {
            let root = report
                .compute_state_root()
                .map_err(|e| format!("{}: #115 59-slot state root reduction failed: {e}", path.display()))?;
            let abci_root_hex = format_hex_32(&root);
            Ok(ReachabilityReport::Complete {
                summary: format!(
                    "{base_summary} extended_inputs=59/59 extended_locus_inputs=16/16 evm_lt_hashes={} abci_root={abci_root_hex}",
                    evm_source.as_str()
                ),
                chain,
                height,
                round,
                abci_root_hex,
                evm_source,
            })
        }
        None => Ok(ReachabilityReport::MissingEvmLtHashes {
            summary: format!("{base_summary} extended_inputs=58/59 extended_locus_inputs=16/16"),
            chain,
            height,
            round,
        }),
    }
}

/// Translate a complete canonical #115 `.rmp` state file into deterministic JSON.
/// Fails closed on incomplete, corrupt, or non-`.rmp` inputs.
pub fn translate(path: &Path) -> Result<(TranslatedStateMeta, String), String> {
    let bytes = read_rmp_bytes(path)?;
    let state = read_state_file(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    let checkpoint: NamedCheckpoint = decode_named_checkpoint(&bytes)
        .map_err(|e| format!("{}: cannot decode canonical #115 named checkpoint: {e}", path.display()))?;
    let paired_evm = discover_evm_lt_hashes(path)?;
    let report = Node115RootReport::from_state_file_extended_with_evm_lt_hashes(
        &state,
        paired_evm.as_ref().map(|(h, _)| h),
    )
    .map_err(|e| format!("{}: extended #115 root projection failed: {e:?}", path.display()))?;
    let (abci_root_hex, evm_source, extended_root_slots) = match paired_evm {
        Some((_, src)) => {
            let root = report
                .compute_state_root()
                .map_err(|e| format!("{}: #115 59-slot state root reduction failed: {e}", path.display()))?;
            (Some(format_hex_32(&root)), Some(src), 59usize)
        }
        None => (None, None, 58usize),
    };
    let multi_sig_users = checkpoint
        .trackers
        .multi_sig_tracker
        .as_ref()
        .map_or(0usize, |m| m.len());
    let display_names = checkpoint
        .maps
        .user_to_display_name
        .as_ref()
        .map_or(0usize, |m| m.len());
    let scheduled_cancels = checkpoint
        .maps
        .user_to_scheduled_cancel
        .as_ref()
        .map_or(0usize, |m| m.len());
    let staking_links = checkpoint
        .maps
        .staking_link_tracker
        .as_ref()
        .map_or(0usize, |m| m.len());
    let chain = checkpoint.locus.chn.name();
    let height = checkpoint.locus.ctx.height;
    let round = checkpoint.locus.ctx.round;
    let value = serde_json::json!({
        "format": "node115_named_checkpoint_rmp",
        "chain": chain,
        "height": height,
        "round": round,
        "hardfork_height": checkpoint.locus.ctx.hardfork_height,
        "hardfork_version": checkpoint.locus.ctx.hardfork.version,
        "exchange_fields": 58,
        "locus_fields": 16,
        "extended_root_slots": extended_root_slots,
        "evm_lt_hashes_source": evm_source.map(EvmLtHashesSource::as_str),
        "abci_root": abci_root_hex,
        "counts": {
            "perp_dexs": checkpoint.perp_dexs.0.len(),
            "spot_books": checkpoint.spot_books.0.len(),
            "agents": checkpoint.agent_tracker.agent_to_user.0.len(),
            "sub_accounts": checkpoint.sub_account_tracker.sub_account_to_master.0.len(),
            "vaults": checkpoint.locus.vlt.0.len(),
            "locus_ust": checkpoint.locus.ust.rows.len(),
            "multi_sig_users": multi_sig_users,
            "display_names": display_names,
            "scheduled_cancels": scheduled_cancels,
            "staking_links": staking_links,
        },
    });
    let json = serde_json::to_string_pretty(&value)
        .map_err(|e| format!("failed formatting translated state json: {e}"))?;
    Ok((
        TranslatedStateMeta {
            chain,
            height,
            round,
            abci_root_hex,
            evm_source,
        },
        json,
    ))
}

fn summary(state: &StateFile<'_>, size: usize) -> String {
    let layout = |l| match l {
        Layout::Map => "map",
        Layout::Array => "array",
    };
    let present = |fields: &[Option<&[u8]>]| fields.iter().filter(|f| f.is_some()).count();
    let defaulted = state.defaulted();
    let trackers = read_trackers(state);
    let inputs = match state.root_inputs() {
        Ok(inputs) => format!(
            "{}/59 locus_inputs={}/16 checkpoint_height={}",
            inputs.slots.iter().flatten().count(),
            inputs.locus.iter().flatten().count(),
            inputs.height,
        ),
        Err(node115_abci::state::state_file_inputs::InputError::UnsupportedField(field)) => {
            format!("unsupported:{field}")
        }
        Err(_) => "unsupported".to_owned(),
    };
    format!(
        "#115 state framed: bytes={size} exchange={} fields={}/58 locus={} fields={}/16 ignored_keys={} defaulted={} chain={} trailing={} scalars={} times={} guards={} auctions={} records={} maps={} trackers={} multi_sig_users={} accounts={} votes={} misc={} locus_ust={} root_inputs={inputs}",
        layout(state.exchange.layout),
        present(&state.exchange.fields[1..]),
        layout(state.locus.layout),
        present(&state.locus.fields),
        state.exchange.ignored.len() + state.locus.ignored.len(),
        if defaulted.is_empty() {
            "none".to_owned()
        } else {
            defaulted.join(",")
        },
        state.chain().map_or("unread", |c| c.name()),
        state.trailing,
        match read_scalars(state) {
            Ok(values) => format!("{}/12", values.iter().flatten().count()),
            Err((field, error)) => format!("refused:{field}:{error}"),
        },
        match read_times(state) {
            Ok(values) => format!("{}/3", values.iter().flatten().count()),
            Err((field, error)) => format!("refused:{field}:{error}"),
        },
        match read_guards(state) {
            Ok(guards) => format!("{}/7", guards.count()),
            Err((field, error)) => format!("refused:{field}:{error}"),
        },
        match read_gas_auctions(state) {
            Ok(values) => format!("{}/3", values.iter().flatten().count()),
            Err((field, error)) => format!("refused:{field}:{error}"),
        },
        match read_records(state) {
            Ok(records) => format!("{}/7", records.count()),
            Err((field, error)) => format!("refused:{field}:{error}"),
        },
        match read_user_maps(state) {
            Ok(maps) => format!("{}/5", maps.count()),
            Err((field, error)) => format!("refused:{field}:{error}"),
        },
        match &trackers {
            Ok(trackers) => format!("{}/4", trackers.count()),
            Err((field, error)) => format!("refused:{field}:{error}"),
        },
        // Field 35 loaded as the node keeps it; `unread` when a tracker is refused.
        match trackers {
            Ok(trackers) => trackers
                .multi_sig_tracker
                .map_or("absent".to_owned(), |users| {
                    MultiSigUsers::from_state(users).len().to_string()
                }),
            Err(_) => "unread".to_owned(),
        },
        match read_accounts(state) {
            Ok(accounts) => format!("{}/4", accounts.count()),
            Err((field, error)) => format!("refused:{field}:{error}"),
        },
        match read_votes(state) {
            Ok(votes) => format!("{}/3", votes.count()),
            Err((field, error)) => format!("refused:{field}:{error}"),
        },
        match read_misc(state) {
            Ok(misc) => format!("{}/1", usize::from(misc.is_some())),
            Err((field, error)) => format!("refused:{field}:{error}"),
        },
        match read_locus_ust(state) {
            Ok(Some(ust)) => ust.rows.len().to_string(),
            Ok(None) => "absent".to_owned(),
            Err(error) => format!("refused:ust:{error}"),
        },
    )
}
