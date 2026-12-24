//! Open a #115 `abci_state` file given to `check-reachability`.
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
//! a value #115 refuses is reported with its field. The other value codecs are not
//! reconstructed, so a framed file is reported and then refused: no local
//! state is built from it (`RE-012-i11358-state-file-framing`). The partial root
//! projection (`RE-012-i11358-pair23-A-named-inputs`) reads the Context height and
//! counts only established subtrees.

use std::path::Path;

use info_api::handler::InfoStateSnapshot;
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

use crate::multi_sig_users::MultiSigUsers;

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

/// What a #115 state file contains, as far as this node can read it.
pub fn frame(path: &Path) -> Result<String, String> {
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
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let state = read_state_file(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(summary(&state, bytes.len()))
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
