//! Availability of node #115 root inputs. The local checkpoint protocol is separate.
//!
//! Slot numbers are the compact capture positions at 0x4e34ce0 and 0x54423c0,
//! joined to both checkpoint writers in RE-009-node115-checkpoint-to-root-slots.
//! A missing input must never become an empty or omitted capture in the fold.

mod action_delayer;
mod address_sets;
mod agent_tracker;
mod auctions;
mod bridge2;
mod bucket_guards;
mod c_staking;
mod clocks;
pub mod evm_db_lt_hashes;
mod exchange_msc;
mod funding_error;
mod hil;
mod hyper_evm;
mod hyperliquidity;
mod initial_balance;
mod locus;
mod locus_blp;
mod locus_cls;
mod locus_cls_fields;
mod locus_ctr;
mod locus_ftr;
mod locus_msc;
mod locus_scl;
mod locus_uac;
mod locus_uar;
mod locus_ust;
mod locus_vlt;
mod oh;
mod perp_dexs;
mod pmi;
mod pt;
mod reserve_accumulators;
mod ring_maps;
mod risk_settings;
mod signature_trackers;
mod spot_books;
mod spot_twap;
mod staking;
mod sub_accounts;
mod validator_votes;
mod vtg;

use std::{collections::BTreeMap, fmt, io, path::Path};

use crate::engine::NodeEngine;
use node115_abci::abci_hash::{
    CaptureSlot, EncodeError, ROOT_CAPTURE_SLOT_COUNT, ReductionNode, ReductionRow, blake3_hash,
    compact_exchange::{FragmentError, compact_exchange_rows},
    compute_reduction_tree_root, reduce_top_level_capture,
};

// Slot 0 groups sixteen Locus inputs. The wire-only aux trailer has no slot.
// The final msc is the Exchange field, distinct from the one inside Locus.
const FIELDS: [&str; ROOT_CAPTURE_SLOT_COUNT] = [
    "locus",
    "perp_dexs",
    "spot_books",
    "agent_tracker",
    "funding_distribute_guard",
    "funding_update_guard",
    "sub_account_tracker",
    "allowed_liquidators",
    "bridge2",
    "staking",
    "c_staking",
    "funding_err_dur_guard",
    "max_order_distance_from_anchor",
    "scheduled_freeze_height",
    "cancel_aggressive_orders_at_open_interest_cap_guard",
    "last_hlp_cancel_time",
    "post_only_until_time",
    "post_only_until_height",
    "spot_twap_tracker",
    "user_to_display_name",
    "book_empty_user_states_pruning_guard",
    "user_to_scheduled_cancel",
    "hyperliquidity",
    "spot_disabled",
    "prune_agent_idx",
    "max_hlp_withdraw_fraction_per_day",
    "hlp_start_of_day_account_value",
    "pvs",
    "register_token_gas_auction",
    "perp_deploy_gas_auction",
    "spot_pair_deploy_gas_auction",
    "hyper_evm",
    "vtg",
    "begin_block_logic_guard",
    "user_to_evm_state",
    "multi_sig_tracker",
    "reserve_accumulators",
    "partial_liquidation_cooldown",
    "evm_enabled",
    "validator_l1_vote_tracker",
    "staking_link_tracker",
    "action_delayer",
    "default_hip3_limits",
    "hip3_stale_mark_px_guard",
    "disabled_precompiles",
    "lvt",
    "hip3_no_cross",
    "initial_usdc_evm_system_balance",
    "validator_l1_stream_tracker",
    "user_to_evm_to_l1_wei_remaining",
    "dex_abstraction_enabled",
    "hil",
    "oh",
    "pt",
    "pmi",
    "pmn",
    "lhvt",
    "advt",
    "msc",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootInputSource {
    LocalEngine,
    CompactExchange,
    NamedStateFile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissingRootSlot {
    pub index: usize,
    pub field: &'static str,
}

/// Error returned when combining a named MessagePack state file with a native
/// RocksDB 8.1.1 `EvmState` handle or checkpoint directory.
#[derive(Debug)]
pub enum EvmRootInputError {
    Input(node115_abci::state::state_file_inputs::InputError),
    Io(io::Error),
}

impl fmt::Display for EvmRootInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(err) => write!(f, "state file input error: {err:?}"),
            Self::Io(err) => write!(f, "EvmState RocksDB I/O error: {err}"),
        }
    }
}

impl std::error::Error for EvmRootInputError {}

impl From<node115_abci::state::state_file_inputs::InputError> for EvmRootInputError {
    fn from(err: node115_abci::state::state_file_inputs::InputError) -> Self {
        Self::Input(err)
    }
}

impl From<io::Error> for EvmRootInputError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Failure of the authored complete-root API. This is not a native error variant.
#[derive(Debug, PartialEq, Eq)]
pub enum Node115RootError {
    MissingSlots(Vec<MissingRootSlot>),
    Encode(EncodeError),
}

impl fmt::Display for Node115RootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSlots(missing) => {
                write!(
                    f,
                    "#115 root unavailable, missing {}/{} slots",
                    missing.len(),
                    ROOT_CAPTURE_SLOT_COUNT
                )?;
                for slot in missing {
                    write!(f, " [{}] {}", slot.index, slot.field)?;
                }
                Ok(())
            }
            Self::Encode(error) => write!(f, "#115 root encoding failed: {error:?}"),
        }
    }
}

impl std::error::Error for Node115RootError {}

/// One position in the capture, including positions whose inputs are unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootSlot<'a> {
    pub index: usize,
    pub field: &'static str,
    /// None means unknown. Even a known empty or omitted capture requires evidence.
    pub capture: Option<&'a CaptureSlot>,
}

/// One of the sixteen Locus children grouped under root slot 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocusChild<'a> {
    pub index: usize,
    pub field: &'static str,
    /// None means no established reader supplied this child.
    pub capture: Option<&'a ReductionNode>,
}

/// Diagnostic and reduction state for #115 root inputs. Local engine state
/// supplies none of the 59 slots; a compact Exchange image supplies each slot
/// whose reader succeeds (slot 0 requires all 16 Locus children, and slot 31
/// requires cached `OnceLock` hashes). No partial digest, local fallback, or
/// real-capture parity claim is provided.
#[derive(Debug, PartialEq, Eq)]
pub struct Node115RootReport {
    height: u64,
    source: RootInputSource,
    slots: [Option<CaptureSlot>; ROOT_CAPTURE_SLOT_COUNT],
    locus: locus::LocusChildren,
}

impl NodeEngine {
    /// Local block, ledger and KVS digests supply no #115 capture outcomes.
    /// Keep the same missing inputs after a local checkpoint restore.
    pub fn node115_root_report(&self) -> Node115RootReport {
        Node115RootReport {
            height: self.latest_height(),
            source: RootInputSource::LocalEngine,
            slots: std::array::from_fn(|_| None),
            locus: std::array::from_fn(|_| None),
        }
    }
}

impl Node115RootReport {
    /// Read the established subset of a named MessagePack state file.
    /// The height is decoded from Locus Context. Unknown slots stay missing
    /// and prevent reduction, exactly as with incomplete compact images.
    pub fn from_state_file(
        state: &node115_abci::state::state_file::StateFile<'_>,
    ) -> Result<Self, node115_abci::state::state_file_inputs::InputError> {
        let inputs = state.root_inputs()?;
        Ok(Self {
            height: inputs.height,
            source: RootInputSource::NamedStateFile,
            slots: inputs.slots,
            locus: inputs.locus,
        })
    }

    /// Extended named MessagePack state-file projection covering 58/59
    /// Exchange slots (+0 `locus` when all 16 Locus children are present, +1, 2,
    /// 3, 6, 8, 9, 10, 18, 19, 21, 22, 32, 34, 35, 36, 39, 40, 41, 48, 49, 52,
    /// 53, 56, 57, 58) and all 16/16 Locus children (+0.1 `cls`, 0.2 `scl`,
    /// 0.3 `ftr`, 0.4 `ust`, 0.7 `uaR`, 0.8 `blp`, 0.10 `ctr`, 0.11 `uac`,
    /// 0.12 `vlt`, 0.15 `msc`). Use
    /// [`Self::from_state_file_extended_with_evm_lt_hashes`] to also include
    /// slot 31 (`hyper_evm`, completing all 59/59 slots for [`Self::compute_state_root`])
    /// with paired RocksDB `evm_db` `LtHashes`. Unread slots stay missing and
    /// prevent complete-root reduction.
    pub fn from_state_file_extended(
        state: &node115_abci::state::state_file::StateFile<'_>,
    ) -> Result<Self, node115_abci::state::state_file_inputs::InputError> {
        Self::from_state_file_extended_with_evm_lt_hashes(state, None)
    }

    /// Extended named MessagePack state-file projection that also projects
    /// slot 31 (`hyper_evm`, completing all 59/59 Exchange slots & 16/16 Locus
    /// children for [`Self::compute_state_root`]) when paired RocksDB `evm_db`
    /// `LtHashes` are supplied.
    pub fn from_state_file_extended_with_evm_lt_hashes(
        state: &node115_abci::state::state_file::StateFile<'_>,
        evm_lt_hashes: Option<&node115_abci::lt_hash::LtHashes>,
    ) -> Result<Self, node115_abci::state::state_file_inputs::InputError> {
        let inputs = state.root_inputs_extended_with_evm_lt_hashes(evm_lt_hashes)?;
        Ok(Self {
            height: inputs.height,
            source: RootInputSource::NamedStateFile,
            slots: inputs.slots,
            locus: inputs.locus,
        })
    }

    /// Rebuild `LtHashes` directly from an open native RocksDB 8.1.1 `EvmState`
    /// shard (`Ea`/`Ec`/`Es`) and project all 59/59 Exchange slots & 16/16 Locus
    /// children for [`Self::compute_state_root`].
    pub fn from_state_file_and_evm_db(
        state: &node115_abci::state::state_file::StateFile<'_>,
        evm_db: &node115_rocksdb_checkpoint::OwnedDatabase,
    ) -> Result<Self, EvmRootInputError> {
        let lt_hashes = evm_db_lt_hashes::rebuild_evm_lt_hashes(evm_db)?;
        Ok(Self::from_state_file_extended_with_evm_lt_hashes(
            state,
            Some(&lt_hashes),
        )?)
    }

    /// Load `{checkpoint_dir}/lt_hashes.json` if present and valid, or rebuild
    /// `LtHashes` from `evm_db` and persist the sidecar, then project all 59/59
    /// Exchange slots & 16/16 Locus children for [`Self::compute_state_root`].
    pub fn from_state_file_and_evm_checkpoint(
        state: &node115_abci::state::state_file::StateFile<'_>,
        checkpoint_dir: &Path,
        evm_db: &node115_rocksdb_checkpoint::OwnedDatabase,
    ) -> Result<(Self, io::Result<()>), EvmRootInputError> {
        let (lt_hashes, save_res) =
            evm_db_lt_hashes::load_or_rebuild_evm_lt_hashes(checkpoint_dir, evm_db)?;
        let report = Self::from_state_file_extended_with_evm_lt_hashes(state, Some(&lt_hashes))?;
        Ok((report, save_res))
    }

    /// Inspect a materialized 0x42c8-byte compact Exchange object at a caller-pinned
    /// height, before startup rewriting. This does not decode a serialized file,
    /// authenticate that object or associate it with a running engine.
    pub fn from_compact_exchange(image: &[u8], height: u64) -> Result<Self, FragmentError> {
        Self::from_compact_exchange_with_address_nodes(image, height, &BTreeMap::new())
    }

    /// Also inspect slots 7 and 44 using borrowed B-tree node images. A key
    /// is a fixture ID matching the corresponding stored pointer word. No
    /// pointer is followed. Missing or inconsistent node images leave just
    /// that set unavailable. An empty set requires no external bytes.
    pub fn from_compact_exchange_with_address_nodes(
        image: &[u8],
        height: u64,
        nodes: &BTreeMap<u64, &[u8]>,
    ) -> Result<Self, FragmentError> {
        Self::inspect(image, height, nodes, &BTreeMap::new())
    }

    /// Inspect Address sets and ordered maps with borrowed allocation images.
    /// Stored pointer words are opaque keys in this table. This never reads
    /// process memory. Missing bytes or unsupported nonempty map layouts
    /// leave only the affected capture unavailable.
    pub fn from_compact_exchange_with_allocations(
        image: &[u8],
        height: u64,
        allocations: &BTreeMap<u64, &[u8]>,
    ) -> Result<Self, FragmentError> {
        Self::inspect(image, height, allocations, allocations)
    }

    fn inspect(
        image: &[u8],
        height: u64,
        nodes: &BTreeMap<u64, &[u8]>,
        allocations: &BTreeMap<u64, &[u8]>,
    ) -> Result<Self, FragmentError> {
        let mut slots = std::array::from_fn(|_| None);
        // The checked compact decoder validates extent, height and tags
        // before any additional offset is read from this image.
        let rows = compact_exchange_rows(image, height)?;
        for row in rows
            .into_iter()
            .chain(bucket_guards::rows(image))
            .chain(clocks::rows(image))
            .chain(funding_error::rows(image))
            .chain(initial_balance::rows(image))
            .chain(pmi::rows(image))
            .chain(risk_settings::rows(image))
            .chain(hil::rows(image))
            .chain(auctions::rows(image))
            .chain(address_sets::rows(image, nodes))
            .chain(ring_maps::rows(image, allocations))
            .chain(signature_trackers::rows(image, allocations))
            .chain(vtg::rows(image, allocations))
            .chain(hyper_evm::rows(image, allocations))
            .chain(hyperliquidity::rows(image, allocations))
            .chain(oh::rows(image, allocations))
            .chain(reserve_accumulators::rows(image, allocations))
            .chain(spot_twap::rows(image, allocations))
            .chain(sub_accounts::rows(image, allocations))
            .chain(staking::rows(image, allocations))
            .chain(agent_tracker::rows(image, allocations))
            .chain(pt::rows(image, allocations))
            .chain(exchange_msc::rows(image, allocations))
            .chain(action_delayer::rows(image, allocations))
            .chain(validator_votes::rows(image, allocations))
            .chain(spot_books::rows(image, allocations))
            .chain(perp_dexs::rows(image, allocations))
            .chain(bridge2::rows(image, allocations))
            .chain(c_staking::rows(image, allocations))
        {
            // Indices are constants of the recovered visitors, never supplied
            // by the checkpoint. Do not compact the gaps between those indices.
            let slot = &mut slots[row.index as usize];
            assert!(slot.is_none(), "duplicate compact Exchange visitor");
            *slot = Some(CaptureSlot::Value(row.value));
        }
        let locus = locus::children(image, nodes, allocations);
        if let Some(group) = locus::group(&locus) {
            assert!(slots[0].is_none(), "duplicate Locus capture");
            slots[0] = Some(CaptureSlot::Value(group));
        }
        Ok(Self {
            height,
            source: RootInputSource::CompactExchange,
            slots,
            locus,
        })
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn source(&self) -> RootInputSource {
        self.source
    }

    pub fn slots(&self) -> impl ExactSizeIterator<Item = RootSlot<'_>> {
        self.slots.iter().enumerate().map(|(index, slot)| RootSlot {
            index,
            field: FIELDS[index],
            capture: slot.as_ref(),
        })
    }

    pub fn missing_slots(&self) -> impl Iterator<Item = RootSlot<'_>> {
        self.slots().filter(|slot| slot.capture.is_none())
    }

    /// The sixteen Locus children of slot 0 in native order. Slot 0 is
    /// present exactly when every child is present.
    pub fn locus_children(&self) -> impl ExactSizeIterator<Item = LocusChild<'_>> {
        self.locus.iter().enumerate().map(|(index, child)| LocusChild {
            index,
            field: locus::LOCUS_FIELDS[index],
            capture: child.as_ref(),
        })
    }

    pub fn missing_locus_children(&self) -> impl Iterator<Item = LocusChild<'_>> {
        self.locus_children().filter(|child| child.capture.is_none())
    }

    /// Reduce exactly 59 established inputs. Unknown inputs are not native Empty
    /// or Omitted outcomes, and no partial digest is returned.
    pub fn compute_state_root(&self) -> Result<[u8; 32], Node115RootError> {
        let missing: Vec<_> = self
            .missing_slots()
            .map(|slot| MissingRootSlot {
                index: slot.index,
                field: slot.field,
            })
            .collect();
        if !missing.is_empty() {
            return Err(Node115RootError::MissingSlots(missing));
        }
        let rows = reduce_top_level_capture(
            self.slots
                .clone()
                .map(|slot| slot.expect("all missing slots were rejected")),
        );
        compute_reduction_tree_root(&rows).map_err(Node115RootError::Encode)
    }
}

impl fmt::Display for Node115RootReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let source = match self.source {
            RootInputSource::LocalEngine => "local engine",
            RootInputSource::CompactExchange => "compact Exchange image",
            RootInputSource::NamedStateFile => "named MessagePack state file",
        };
        let missing = self.missing_slots().count();
        if missing == 0 {
            return write!(
                f,
                "#115 root inputs complete at height {} ({source}), {}/{} slots present",
                self.height, ROOT_CAPTURE_SLOT_COUNT, ROOT_CAPTURE_SLOT_COUNT
            );
        }
        write!(
            f,
            "#115 root unavailable at height {} ({source}), missing {}/{} slots",
            self.height, missing, ROOT_CAPTURE_SLOT_COUNT
        )?;
        for slot in self.missing_slots() {
            write!(f, " [{}] {}", slot.index, slot.field)?;
        }
        if self.slots[0].is_none() {
            write!(
                f,
                "; locus missing {}/{} children",
                self.missing_locus_children().count(),
                locus::LOCUS_CHILD_COUNT
            )?;
            for child in self.missing_locus_children() {
                write!(f, " [0.{}] {}", child.index, child.field)?;
            }
        }
        Ok(())
    }
}

/// A present payload always precedes marker 1. An absent payload leaves
/// only the original marker index 1, with an eight-byte zero preimage.
fn optional(value: Option<ReductionNode>) -> ReductionNode {
    let mut rows = Vec::with_capacity(2);
    let marker = u64::from(value.is_some());
    if let Some(value) = value {
        rows.push(ReductionRow { index: 0, value });
    }
    rows.push(ReductionRow {
        index: 1,
        value: ReductionNode::Leaf(blake3_hash(&marker.to_le_bytes())),
    });
    ReductionNode::Nested(rows)
}

/// The native runners create a destination on its first visit. A child
/// receiving no visits is omitted. One visit writing zero bytes creates
/// an actual empty-input leaf.
struct Stream(Option<node115_abci::abci_hash::Blake3Hasher>);

impl Stream {
    fn new() -> Self {
        Self(None)
    }
    fn append(&mut self, bytes: &[u8]) {
        self.0
            .get_or_insert_with(node115_abci::abci_hash::Blake3Hasher::new)
            .update(bytes);
    }
    fn word(&mut self, value: u64) {
        self.append(&value.to_le_bytes());
    }
    fn finish(self) -> Option<ReductionNode> {
        self.0.map(|s| ReductionNode::Leaf(s.finalize()))
    }
}

fn group(children: impl IntoIterator<Item = Option<ReductionNode>>) -> ReductionNode {
    ReductionNode::Nested(
        children
            .into_iter()
            .enumerate()
            .filter_map(|(i, v)| {
                Some(ReductionRow {
                    index: i as u64,
                    value: v?,
                })
            })
            .collect(),
    )
}

fn word_leaf(n: u64) -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(&n.to_le_bytes()))
}

fn with_unit(value: Option<ReductionNode>) -> Option<ReductionNode> {
    Some(group([
        Some(value?),
        Some(ReductionNode::Leaf(blake3_hash(&[]))),
    ]))
}

impl Stream {
    fn time(&mut self, b: &[u8]) {
        use node115_abci::abci_hash::signature_tracker::PackedDateTime;
        let time = PackedDateTime {
            date: i32::from_le_bytes(b[..4].try_into().unwrap()),
            secs: u32::from_le_bytes(b[4..8].try_into().unwrap()),
            frac: u32::from_le_bytes(b[8..12].try_into().unwrap()),
        };
        self.append(&time.leaf_bytes());
    }
}

#[cfg(test)]
mod root_completion_tests {
    use super::*;

    fn report(slots: [Option<CaptureSlot>; ROOT_CAPTURE_SLOT_COUNT]) -> Node115RootReport {
        Node115RootReport {
            height: 41,
            source: RootInputSource::CompactExchange,
            slots,
            locus: std::array::from_fn(|_| None),
        }
    }

    #[test]
    fn every_single_missing_slot_prevents_reduction() {
        for missing_index in 0..ROOT_CAPTURE_SLOT_COUNT {
            let mut slots = std::array::from_fn(|_| Some(CaptureSlot::Empty));
            slots[missing_index] = None;
            let error = report(slots).compute_state_root().unwrap_err();
            let Node115RootError::MissingSlots(missing) = &error else {
                panic!("unexpected error: {error:?}");
            };
            assert_eq!(missing.len(), 1);
            assert_eq!(missing[0].index, missing_index);
            assert_eq!(missing[0].field, FIELDS[missing_index]);
            assert!(
                error
                    .to_string()
                    .contains(&format!("[{missing_index}] {}", FIELDS[missing_index]))
            );
        }
    }

    #[test]
    fn explicit_empty_and_omitted_slots_are_not_missing() {
        let root = report(std::array::from_fn(|index| {
            Some(if index % 2 == 0 {
                CaptureSlot::Empty
            } else {
                CaptureSlot::Omitted
            })
        }));
        assert_eq!(
            root.compute_state_root(),
            compute_reduction_tree_root(&[]).map_err(Node115RootError::Encode)
        );
    }

    #[test]
    fn present_empty_children_keep_their_original_indices() {
        let mut slots = std::array::from_fn(|_| Some(CaptureSlot::Empty));
        slots[0] = Some(CaptureSlot::Value(ReductionNode::Nested(vec![])));
        slots[58] = Some(CaptureSlot::Value(ReductionNode::Leaf(blake3_hash(&[]))));
        let expected = compute_reduction_tree_root(&[
            ReductionRow {
                index: 0,
                value: ReductionNode::Nested(vec![]),
            },
            ReductionRow {
                index: 58,
                value: ReductionNode::Leaf(blake3_hash(&[])),
            },
        ]);
        assert_eq!(
            report(slots).compute_state_root(),
            expected.map_err(Node115RootError::Encode)
        );
    }
}
