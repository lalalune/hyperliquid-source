//! Node #115 `AbciEngine::apply_block` bodies at `0x5a04e40` and `0x5a06600`.
//!
//! Independently authored from offline `#115` machine-code emulation in
//! `research/work-items/RE-009-i3923-apply-block-emulation-115` and
//! `research/work-items/RE-009-node115-abci-fast-application`.
//!
//! The two monomorphizations share control flow but use distinct state layouts
//! and five different helper bodies. These typed inputs describe logical fields,
//! not a cast between the two native representations.

use std::collections::BTreeMap;

use node115_checkpoint_clock_text::ClockWords;
use node115_digest_reference_handoff::Digest;

/// Required `features_ok` chain byte compared at `0x5a04f52` (`cmpb $0x3, 0xb9a(%rcx)`).
pub const REQUIRED_CHAIN_TAG: u8 = 3;

/// `self.raw_hash_mode` discriminant selecting replay mode (`0x5a04f7b`, `0x5a05598`, `0x5a055f2`).
pub const REPLAY_CONTEXT_MODE: u64 = 2;

/// Byte offset added to each header action pointer (`0x5a05245`: `add $0x10, %rax`).
pub const ACTION_ARC_DATA_OFFSET: u64 = 0x10;

/// Diagnostic EVM DB path passed to `0x4e4a740` on digest mismatch (`0x93a5dd`, len `0x1b`).
pub const BAD_EVM_DB_PATH: &str = "/tmp/evm_db_bad_abci_digest";

/// Diagnostic state snapshot path passed to `0x4e4a740` on digest mismatch (`0x93a5f8`, len `0x23`).
pub const BAD_ABCI_STATE_PATH: &str = "/tmp/abci_state_bad_abci_digest.rmp";

/// Warning message emitted on quorum digest batch (`0x93a6b9`, len 31 encoded as `0x3f`).
pub const QUORUM_WARN_MESSAGE: &str = "new abci digests reached quorum";

/// UTC timestamp format string used for the quorum warning (`0x93a6a3`, len `0x16`).
pub const QUORUM_TIME_FORMAT: &str = "%Y-%m-%dT%H:%M:%S%.3fZ";

/// `l1/src/exchange/exchange.rs` line for `freeze_height >= self.locus.context.height()`.
pub const LINE_EXCHANGE_FREEZE_INVARIANT: u32 = 607;
/// `l1/src/abci/engine.rs` line for `!self.state.is_frozen()`.
pub const LINE_ENGINE_NOT_FROZEN: u32 = 168;
/// `l1/src/abci/engine.rs` line for `round > parent_round`.
pub const LINE_ENGINE_ROUND_ADVANCES: u32 = 169;
/// `l1/src/abci/engine.rs` line for `state.round == parent_round`.
pub const LINE_ENGINE_PARENT_ROUND_EQ: u32 = 170;
/// `l1/src/abci/engine.rs` line for `state.parent_time == block.parent_time`.
pub const LINE_ENGINE_PARENT_TIME_EQ: u32 = 171;
/// `l1/src/abci/engine.rs` line for `header_actions == payload_actions`.
pub const LINE_ENGINE_ACTION_COUNT_EQ: u32 = 172;
/// `l1/src/abci/engine.rs` line for `features_ok`.
pub const LINE_ENGINE_FEATURES_OK: u32 = 175;
/// `l1/src/abci/engine.rs` line for replay height `assert_eq!`.
pub const LINE_ENGINE_REPLAY_HEIGHT_EQ: u32 = 262;
/// `l1/src/abci/engine.rs` line for digest mismatch panic.
pub const LINE_ENGINE_DIGEST_MISMATCH: u32 = 431;

/// Three-state tag/value pair at `[engine + 0x00..+0x10]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EngineWatermarkMode {
    /// Normal mode with no raw-hash quorum height recorded yet (tag `0`).
    None,
    /// Normal mode with an active raw-hash quorum height watermark (tag `1`).
    Some(u64),
    /// Replay mode (tag `2`), bypassing TLS block-depth updates, quorum checks, and pruning.
    Replay,
}

impl EngineWatermarkMode {
    /// Whether this mode equals `REPLAY_CONTEXT_MODE` (`2`).
    pub const fn is_replay(self) -> bool {
        matches!(self, Self::Replay)
    }

    /// Update the watermark with a non-empty batch maximum using unsigned `u64` ordering,
    /// matching `0x5a05787..0x5a057a6`.
    pub fn observe_max(&mut self, batch_max: u64) {
        match *self {
            Self::Some(prev) if batch_max < prev => {}
            Self::None | Self::Some(_) => *self = Self::Some(batch_max),
            Self::Replay => {}
        }
    }
}

/// Dual-representation `L1Map<u64, Digest>` stored at `[engine + 0x3e0]` and `[engine + 0x400]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HistoryMapRepr {
    /// `BTreeMap<u64, Digest>` representation (`word0 == 1 << 63`).
    BTree {
        /// Whether the root node pointer is non-null (distinct from an empty tree with null root).
        has_root: bool,
        /// Tree height (`[map + 0x10]`).
        height: u64,
        /// Sorted key-digest pairs stored in the tree.
        entries: BTreeMap<u64, Digest>,
    },
    /// `VecDeque<(u64, Digest)>` ring-buffer representation (`word0 != 1 << 63`).
    VecDeque {
        /// Ring buffer capacity (`[map + 0x00]`).
        cap: u64,
        /// Logical head index in the ring (`[map + 0x10]`).
        head: u64,
        /// Logical elements in ascending key order (length at `[map + 0x18]`).
        entries: Vec<(u64, Digest)>,
    },
}

impl HistoryMapRepr {
    fn packed(entries: Vec<(u64, Digest)>) -> Self {
        Self::VecDeque {
            cap: entries.len() as u64,
            head: 0,
            entries,
        }
    }

    /// Split valid history descriptors whose output heights are determined.
    /// Return None without mutation if additional tree topology is required.
    pub fn split_known_shape(&mut self, cutoff: u64) -> Option<SplitOffHookOutput> {
        let Self::BTree {
            has_root: true,
            height: height @ (1 | 2),
            entries,
        } = self
        else {
            return self.split_to_deques(cutoff);
        };

        // At height two a minimal valid tree has 1 + 2*(5 + 6*5)
        // rows. Height one can hold 11 + 12*11. In the overlap we
        // need the original child occupancy, absent from this descriptor.
        let left = entries.range(..cutoff).count();
        if *height == 2 {
            if [left, entries.len() - left]
                .into_iter()
                .any(|len| (71..=143).contains(&len))
            {
                return None;
            }
        }

        let levels = |len| if len > 143 { 2 } else { 1 };
        let heights = [levels(left), levels(entries.len() - left)];
        Some(self.split_tree(cutoff, heights))
    }

    /// Resolve a height-two split using pre-split leaf key counts in order.
    /// The caller supplies the target topology, independent of the host map.
    /// A single separator (at either internal level) lies between each pair.
    pub fn split_with_leaf_counts(
        &mut self,
        cutoff: u64,
        leaves: &[u8],
    ) -> Option<SplitOffHookOutput> {
        let (before, _) = self.leaf_cut(cutoff, leaves)?;
        Some(self.split_at_separator(cutoff, before, leaves.len()))
    }

    /// As for split_with_leaf_counts, but carry the retained history's
    /// occupancy forward for the next prune. Clear it below height two,
    /// where split_known_shape is sufficient. Leave both inputs on error.
    pub fn split_tracking_suffix(
        &mut self,
        cutoff: u64,
        leaves: &mut Vec<u8>,
    ) -> Option<SplitOffHookOutput> {
        let (before, removed) = self.leaf_cut(cutoff, leaves)?;
        let split = self.split_at_separator(cutoff, before, leaves.len());
        if matches!(split.kept, Self::BTree { height: 2, .. }) {
            Self::repair_suffix(leaves, before, removed);
        } else {
            leaves.clear();
        }
        Some(split)
    }

    fn repair_suffix(leaves: &mut Vec<u8>, before: usize, removed: u8) {
        leaves.drain(..before);
        leaves[0] -= removed;
        // 0x4ca412a: combine with the next leaf and its separator
        // if they fit. Otherwise a short edge borrows up to six.
        let combined = leaves[0] + 1 + leaves[1];
        if combined < 12 {
            leaves.remove(0);
            leaves[0] = combined;
        } else if leaves[0] < 6 {
            leaves[1] -= 6 - leaves[0];
            leaves[0] = 6;
        }
    }

    /// Publish across ring and tree representations. A ring starts with
    /// empty leaf counts, as does a root leaf or empty tree. For deeper
    /// trees supply counts as in publish_tree_row. Decline loads above 77 leaves
    /// without changing either input.
    pub fn publish_history_row(
        &mut self,
        key: u64,
        digest: Digest,
        leaves: &mut Vec<u8>,
    ) -> Option<(Option<Digest>, Option<u64>)> {
        match self {
            Self::BTree {
                has_root,
                height,
                entries,
            } if entries.len() < 32 => {
                // Both writers collect before search, even on a hit.
                // A root leaf has no external occupancy vector.
                match *height {
                    0 if entries.len() <= 11
                        && (*has_root || entries.is_empty())
                        && leaves.is_empty() => {}
                    1 => {
                        self.tree_position(key, leaves)?;
                    }
                    _ => return None,
                }
                let Self::BTree { entries, .. } = self else {
                    unreachable!()
                };
                *self = Self::packed(std::mem::take(entries).into_iter().collect());
                leaves.clear();
            }
            Self::BTree { .. } => return self.publish_tree_row(key, digest, leaves),
            Self::VecDeque { .. } if !leaves.is_empty() => return None,
            Self::VecDeque { .. } => {}
        }
        self.publish_ring(key, digest, Some(leaves))
    }

    fn promote_and_publish(
        &mut self,
        key: u64,
        digest: Digest,
        leaves: &mut Vec<u8>,
    ) -> Option<(Option<Digest>, Option<u64>)> {
        let Self::VecDeque { entries, .. } = self else {
            unreachable!()
        };
        let n = entries.len();
        if n >= 12 * 77 {
            return None;
        }
        // 0x4cc3a15 fills eleven slots and promotes the next key.
        // Right-edge repair at 0x4cc3d33 borrows exactly the deficit.
        let mut counts = vec![11; n / 12];
        let last = n % 12;
        let deficit = 5usize.saturating_sub(last);
        *counts.last_mut().unwrap() -= deficit as u8;
        counts.push((last + deficit) as u8);
        let mut tree = Self::BTree {
            has_root: true,
            height: if counts.len() <= 12 { 1 } else { 2 },
            entries: entries.iter().copied().collect(),
        };
        let result = tree.publish_tree_row(key, digest, &mut counts)?;
        *self = tree;
        *leaves = counts;
        Some(result)
    }

    /// Publish a valid sorted ring row, then keep the newest fifty keys.
    /// A missing key at length >=64 needs the promotion path. Leave the
    /// descriptor unchanged on that path or on invalid input.
    pub fn publish_ring_row(
        &mut self,
        key: u64,
        digest: Digest,
    ) -> Option<(Option<Digest>, Option<u64>)> {
        self.publish_ring(key, digest, None)
    }

    fn publish_ring(
        &mut self,
        key: u64,
        digest: Digest,
        leaves: Option<&mut Vec<u8>>,
    ) -> Option<(Option<Digest>, Option<u64>)> {
        let Self::VecDeque { cap, head, entries } = self else {
            return None;
        };
        let len = entries.len() as u64;
        if *cap > (isize::MAX as u64) / 40
            || len > *cap
            || *head >= (*cap).max(1)
            || entries.windows(2).any(|w| w[0].0 >= w[1].0)
        {
            return None;
        }
        let previous = match entries.binary_search_by_key(&key, |row| row.0) {
            Ok(at) => Some(std::mem::replace(&mut entries[at].1, digest)),
            Err(_) if len >= 64 => return self.promote_and_publish(key, digest, leaves?),
            Err(at) => {
                if len == *cap {
                    // 0x57fdec0 relocates the high span on a tie.
                    *cap = (2 * len).max(4);
                    if *head != 0 && len - *head <= *head {
                        *head += *cap - len;
                    }
                }
                // 0x57ed870 shifts the prefix for equal distances.
                if at <= entries.len() - at {
                    *head = if *head == 0 { *cap - 1 } else { *head - 1 };
                }
                entries.insert(at, (key, digest));
                None
            }
        };
        let cutoff = if entries.len() > 50 {
            let at = entries.len() - 50;
            let cutoff = entries[at].0;
            *self = Self::packed(entries.split_off(at));
            Some(cutoff)
        } else {
            None
        };
        Some((previous, cutoff))
    }

    /// Apply the tree arms at 0x5a03fa0 and 0x5a046f0, including the
    /// post-write retention check. Same shape requirements as write_tree_row.
    /// Return the old digest and the cutoff key used, if any.
    pub fn publish_tree_row(
        &mut self,
        key: u64,
        digest: Digest,
        leaves: &mut Vec<u8>,
    ) -> Option<(Option<Digest>, Option<u64>)> {
        let previous = self.write_tree_row(key, digest, leaves)?;
        let Self::BTree { entries, .. } = self else {
            unreachable!()
        };
        if entries.len() < 51 {
            return Some((previous, None));
        }
        let cutoff = *entries.keys().rev().nth(49).unwrap();
        // The write preserved the validated counts. Exactly fifty rows
        // survive, too many for a ring conversion and too few for height two.
        let (before, removed) = self.tree_position(cutoff, leaves).unwrap();
        let split = self.split_at_separator(cutoff, before, leaves.len());
        Self::repair_suffix(leaves, before, removed);
        *self = split.kept;
        Some((previous, Some(cutoff)))
    }

    /// Insert or replace one history row before retention. Supply ordered
    /// leaf occupancies for a rooted height-one or height-two tree. Return
    /// the previous digest, or outer None without changes for invalid shape
    /// or possible height-three growth requiring internal child counts.
    pub fn write_tree_row(
        &mut self,
        key: u64,
        digest: Digest,
        leaves: &mut Vec<u8>,
    ) -> Option<Option<Digest>> {
        let (index, slot) = self.tree_position(key, leaves)?;
        let Self::BTree { entries, height, .. } = self else {
            unreachable!()
        };
        if let Some(value) = entries.get_mut(&key) {
            // Internal separators can match too. No insertion or promotion.
            return Some(Some(std::mem::replace(value, digest)));
        }
        if leaves[index] == 11 {
            // A full root above a full parent needs at least eleven
            // other children with six leaves each, plus twelve here.
            if *height == 2 && leaves.len() >= 78 {
                return None;
            }
            if *height == 1 && leaves.len() == 12 {
                *height = 2;
            }
            // 0x4c5f1fb..0x4c5f30c selects a pivot BEFORE insertion.
            // Slots five and six therefore reverse the usual distribution.
            let left = if slot == 5 || slot > 6 { 6 } else { 5 };
            leaves[index] = left;
            leaves.insert(index + 1, 11 - left);
        } else {
            leaves[index] += 1;
        }
        Some(entries.insert(key, digest))
    }

    // Number of earlier separators and keys removed inside the cut leaf.
    fn leaf_cut(&self, cutoff: u64, leaves: &[u8]) -> Option<(usize, u8)> {
        if !matches!(self, Self::BTree { height: 2, .. }) {
            return None;
        }
        self.tree_position(cutoff, leaves)
    }

    fn tree_position(&self, cutoff: u64, leaves: &[u8]) -> Option<(usize, u8)> {
        let Self::BTree {
            has_root: true,
            height,
            entries,
        } = self
        else {
            return None;
        };
        match height {
            1 if (2..=12).contains(&leaves.len()) => {}
            2 if (12..=144).contains(&leaves.len()) => {}
            _ => return None,
        }
        let left = entries.range(..cutoff).count();
        let mut rank = 0;
        let mut before = 0;
        let mut edge = 0;
        for (index, &count) in leaves.iter().enumerate() {
            if !(5..=11).contains(&count) {
                return None;
            }
            rank += usize::from(count);
            if index + 1 < leaves.len() {
                // Equality follows the left edge at 0x4ca3dad.
                if rank < left {
                    before += 1;
                    edge = rank + 1;
                }
                rank += 1;
            }
        }
        if rank != entries.len() {
            return None;
        }
        Some((before, (left - edge) as u8))
    }

    fn split_at_separator(
        &mut self,
        cutoff: u64,
        before: usize,
        count: usize,
    ) -> SplitOffHookOutput {
        // With two children the border merge consumes the sole root
        // separator iff the combined key count fits (0x4ca3fef/412a).
        // Three children already have at least 6 + 6 + 1 leaf slots.
        let levels = |separators| if separators >= 12 { 2 } else { 1 };
        self.split_tree(cutoff, [levels(before), levels(count - 1 - before)])
    }

    fn split_tree(&mut self, cutoff: u64, [prefix, suffix]: [u64; 2]) -> SplitOffHookOutput {
        let Self::BTree { entries, .. } = self else {
            unreachable!()
        };
        fn side(entries: BTreeMap<u64, Digest>, height: u64) -> HistoryMapRepr {
            if entries.len() < 32 {
                HistoryMapRepr::packed(entries.into_iter().collect())
            } else {
                HistoryMapRepr::BTree {
                    has_root: true,
                    height,
                    entries,
                }
            }
        }

        let kept = side(entries.split_off(&cutoff), suffix);
        let left = entries.len();
        *self = side(std::mem::take(entries), prefix);
        SplitOffHookOutput {
            kept,
            // The null result ending the 0x51e06d0 loop is excluded.
            btree_drain_steps: if left >= 32 { left as u64 } else { 0 },
        }
    }

    /// Split in logical key order when both resulting descriptors are rings.
    /// The caller drops the mutated prefix and installs the returned suffix.
    /// For trees with either side >= 32, leave the input intact for the tree
    /// hook, which must supply the resulting native tree shape.
    pub fn split_to_deques(&mut self, cutoff: u64) -> Option<SplitOffHookOutput> {
        let suffix = match self {
            Self::VecDeque { entries, .. } => {
                let at = entries.partition_point(|&(height, _)| height < cutoff);
                entries.split_off(at)
            }
            Self::BTree { entries, .. } => {
                // Both split helpers compare each side independently with 31.
                if entries.len() > 62 {
                    return None;
                }
                let left = entries.range(..cutoff).count();
                if left > 31 || entries.len() - left > 31 {
                    return None;
                }
                let right = entries.split_off(&cutoff);
                *self = Self::packed(std::mem::take(entries).into_iter().collect());
                right.into_iter().collect()
            }
        };
        Some(SplitOffHookOutput {
            kept: Self::packed(suffix),
            btree_drain_steps: 0,
        })
    }
}

/// Outcome of `0x57f8bb0` (`VecDeque::binary_search_by_key`) in the `VecDeque` lookup branch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VecDequeSearchResult {
    /// `al & 1 == 0`, returning logical index `rdx`.
    Found(u64),
    /// `al & 1 == 1`, key not present.
    NotFound,
}

/// `L1Map<u64, ActionOutcome56>` accumulator state at `[rsp + 0x1c8..+0x1e8]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActionMapState {
    /// `word0 == 1 << 63` and `root == 0` -> `L1MapIntoIter` tag `0`.
    EmptyBTree,
    /// `word0 == 1 << 63` and `root != 0` -> `L1MapIntoIter` tag `1`.
    NonEmptyBTree { root: u64, height: u64, len: u64 },
    /// `word0 != 1 << 63` -> `L1MapIntoIter` tag `2`.
    VecDeque {
        cap: u64,
        ptr: u64,
        head: u64,
        len: u64,
    },
}

impl ActionMapState {
    /// Convert to the `L1MapIntoIter` tag passed to `0x5b785d0` (`0x5a054f0..0x5a05519`).
    pub const fn into_iter_tag(self) -> u64 {
        match self {
            Self::EmptyBTree => 0,
            Self::NonEmptyBTree { .. } => 1,
            Self::VecDeque { .. } => 2,
        }
    }
}

/// One 40-byte header action entry at `[nested + 0x08]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeaderActionRow {
    /// First 32 bytes copied into `vec_b[i][+0x08..+0x28]`.
    pub prefix: [u8; 32],
    /// Raw pointer at `[hdr + 0x20]`; `0x10` is added before storing into `vec_a[i][+0x00..+0x08]`.
    pub arc_ptr: u64,
}

/// One 32-byte entry assembled into `vec_a` and passed to `apply_actions` (`0x5486610`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreparedActionInput {
    /// `header.arc_ptr.wrapping_add(0x10)`.
    pub data_ptr: u64,
    /// Full 24-byte payload copied from `payload_rows[i]`.
    pub payload_words: [u64; 3],
}

/// One 40-byte entry assembled into `vec_b` and passed to `zip_and_combine` (`0x4e44ef0`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IndexedHeaderRow {
    /// 0-based loop index (`r14`).
    pub index: u64,
    /// First 32 bytes of the header row.
    pub prefix: [u8; 32],
}

/// One 64-byte non-sentinel entry returned by `zip_and_combine` (`0x4e44ef0`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MergedActionEntry {
    /// Action index/key at `[elem + 0x00]`.
    pub key: u64,
    /// 56-byte value copied from `[elem + 0x08..+0x40]`.
    pub value: [u8; 56],
}

/// Replaced `Option<Vec<Item64>>` returned by `0x4dd0010` at `[sret + 0x20..+0x38]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplacedActionVec {
    /// Capacity word (`0` skips dealloc; non-zero deallocates `cap << 6` bytes).
    pub cap: u64,
    /// Element count dropped via `0x5b232a0` in `[0..len)`.
    pub len: u64,
}

/// One 104-byte (`0x68`) quorum entry in `end_block` output vectors 1 and 2.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuorumEntry115 {
    /// Height at `[entry + 0x00]`.
    pub height: u64,
    /// Middle 64 bytes at `[entry + 0x08..+0x48]`.
    pub metadata: [u8; 64],
    /// 32-byte digest at `[entry + 0x48..+0x68]`.
    pub digest: Digest,
}

/// Mutable engine + state snapshot inspected and updated by `apply_block_115`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApplyBlockEngine115 {
    /// `[engine + 0x00..+0x10]`: raw-hash quorum watermark or replay mode (`2`).
    pub raw_hash_mode: EngineWatermarkMode,
    /// `[engine + 0x10..+0x20]`: ABCI-digest quorum watermark.
    pub digest_watermark: Option<u64>,
    /// `[state + 0x28]`: current block height.
    pub state_height: u64,
    /// `[state + 0x30]`: current block round.
    pub state_round: u64,
    /// `[state + 0x18..+0x28]`: 128-bit parent time pair.
    pub state_parent_time: (u64, u64),
    /// `[state + 0x10e8..+0x10f8]`: optional freeze height.
    pub freeze_height: Option<u64>,
    /// `[state + 0xb9a]`: chain / feature version byte (must equal `3`).
    pub feature_tag: u8,
    /// `[[engine + 0x458] + 0x10]`: atomic replay height counter.
    pub replay_counter: u64,
    /// Thread-local block nesting depth accessed via `0x150bfd0`.
    pub tls_block_depth: u64,
    /// `[engine + 0x3e0..+0x400]`: raw-hash local history map.
    pub raw_history: HistoryMapRepr,
    /// `[engine + 0x400..+0x420]`: ABCI-digest local history map.
    pub digest_history: HistoryMapRepr,
}

/// Block input passed to `apply_block_115`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApplyBlockInput115 {
    /// `[nested + 0x18]`: incoming round.
    pub round: u64,
    /// `[nested + 0x20]`: expected parent round.
    pub parent_round: u64,
    /// `[nested + 0x28..+0x38]`: expected 128-bit parent time pair.
    pub parent_time: (u64, u64),
    /// `[nested + 0x38..+0x44]`: 12-byte clock passed to `begin_block`.
    pub clock_words: ClockWords,
    /// `[nested + 0x10]`: declared header action count.
    pub header_action_count: u64,
    /// `[outer + 0x10]`: declared payload action count.
    pub payload_action_count: u64,
    /// Header action rows (`len == header_action_count` when guard 5 passes).
    pub header_rows: Vec<HeaderActionRow>,
    /// Payload action rows (`None` encodes the `1 << 63` early-stop niche).
    pub payload_rows: Vec<Option<[u64; 3]>>,
}

/// Full 249-byte (`0xf9`) return payload written to `[out]` on normal completion.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApplyBlockReturn115 {
    /// `[out + 0x00..+0x18]`: sret output of `begin_block` (`0x5483850`).
    pub begin_block_out: [u8; 24],
    /// `[out + 0x18..+0x30]`: sret output of `after_actions` (`0x5b785d0`).
    pub action_summary_out: [u8; 24],
    /// `[out + 0x30..+0x78]`: sret output of `end_block` (`0x54897e0`), including its prefix word
    /// slice and both vector headers.
    pub end_block_prefix: [u8; 24],
    /// Length of `end_block` raw-hash quorum vector (`[out + 0x58]`).
    pub end_block_raw_quorum_len: u64,
    /// Length of `end_block` digest quorum vector (`[out + 0x70]`).
    pub end_block_digest_quorum_len: u64,
    /// `[out + 0x78..+0xf8]`: sret output of `post_apply_block` (`0x5a07ec0`).
    pub post_apply_out: [u8; 128],
    /// `[out + 0xf8]`: whether `self.freeze_height` changed between entry and exit.
    pub freeze_changed: bool,
}

/// Trailing 32 bytes of the inner save result at 0x4e35f72 / 0x4e364a2.
/// The first helper's 24 bytes are opaque. Its backing storage, if any,
/// must remain live in the host. The final word is the pre-save height.
#[derive(Debug, PartialEq, Eq)]
pub struct SnapshotTail115 {
    pub auxiliary: [u8; 24],
    pub height: u64,
}

impl ApplyBlockEngine115 {
    /// Writer portion of SnapshotPublisher::write for 0x4e35e90 / 0x4e363c0.
    /// The host binds the auxiliary helper to state +0x1108 / +0x1c78.
    /// Child codecs and the file sink see the same state and periodic path
    /// used by the publisher. Failures propagate here instead of unwinding.
    pub fn write_named_snapshot<E>(
        &self,
        periodic: &str,
        auxiliary: impl FnOnce(u64) -> [u8; 24],
        encode: impl FnMut(
            crate::state::named_checkpoint::CheckpointField,
            &mut Vec<u8>,
        ) -> Result<(), E>,
        write: impl FnOnce(&[u8], &str) -> Result<(), E>,
    ) -> Result<(Vec<u8>, SnapshotTail115), E> {
        let height = self.state_height;
        let auxiliary = auxiliary(height);
        let bytes = crate::state::named_checkpoint::encode_named_checkpoint(encode)?;
        write(&bytes, periodic)?;
        Ok((bytes, SnapshotTail115 { auxiliary, height }))
    }
}

/// Present checkpoint returned by 0x5a07ec0 and 0x5a08720. The first
/// 56 bytes are opaque serializer output, including native descriptors.
/// Copying this record does not transfer ownership of any backing storage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PostApplyCheckpoint115 {
    pub descriptors: [u8; 56],
    pub height: u64,
    pub linked_digest: Digest,
    pub state_digest: Digest,
}

impl PostApplyCheckpoint115 {
    const ABSENT: [u8; 8] = (1u64 << 63).to_le_bytes();

    /// Decode the post-apply portion at apply output +0x78. Replay writes
    /// only the niche word. No other byte has meaning on an absent return.
    pub fn decode(bytes: &[u8; 128]) -> Option<Self> {
        if bytes[..8] == Self::ABSENT {
            return None;
        }
        Some(Self {
            descriptors: bytes[..56].try_into().unwrap(),
            height: u64::from_le_bytes(bytes[56..64].try_into().unwrap()),
            linked_digest: bytes[64..96].try_into().unwrap(),
            state_digest: bytes[96..].try_into().unwrap(),
        })
    }

    /// Write only defined bytes. Reject a descriptor colliding with the
    /// absence niche before modifying the output.
    pub fn write(checkpoint: Option<&Self>, out: &mut [u8; 128]) -> Option<()> {
        let Some(row) = checkpoint else {
            out[..8].copy_from_slice(&Self::ABSENT);
            return Some(());
        };
        if row.descriptors[..8] == Self::ABSENT {
            return None;
        }
        out[..56].copy_from_slice(&row.descriptors);
        out[56..64].copy_from_slice(&row.height.to_le_bytes());
        out[64..96].copy_from_slice(&row.linked_digest);
        out[96..].copy_from_slice(&row.state_digest);
        Some(())
    }
}

impl ApplyBlockReturn115 {
    pub fn checkpoint(&self) -> Option<PostApplyCheckpoint115> {
        PostApplyCheckpoint115::decode(&self.post_apply_out)
    }
}

/// Failures of the bounded history projection. The native writers assume
/// valid descriptors. A later failure does not roll back the first write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PostApplyError115 {
    Plan(crate::engine::RootPlanError),
    DigestHistory,
    RawHistory,
    ReservedDescriptor,
}

impl ApplyBlockEngine115 {
    /// History and return portion of 0x5a07ec0 / 0x5a08720 for use in
    /// post_apply_block. Supply current leaf counts after quorum pruning.
    /// The second callback covers serialization through visor publication.
    /// Clocks, maintenance and storage ownership remain with the caller.
    pub fn post_apply_history(
        &mut self,
        cadence: u64,
        digest_leaves: &mut Vec<u8>,
        raw_leaves: &mut Vec<u8>,
        compute: impl FnOnce(&Self) -> Digest,
        checkpoint: impl FnOnce(&Self, crate::engine::CheckpointKind, &Digest) -> ([u8; 56], Digest),
    ) -> Result<[u8; 128], PostApplyError115> {
        use crate::engine::RootPlan;
        let height = self.state_height;
        let plan = RootPlan::select(
            height,
            self.freeze_height,
            self.raw_hash_mode.is_replay(),
            cadence,
        )
        .map_err(PostApplyError115::Plan)?;
        let mut out = [0; 128];
        let mut result = None;
        if plan != RootPlan::Skip {
            let state_digest = compute(self);
            self.digest_history
                .publish_history_row(height, state_digest, digest_leaves)
                .ok_or(PostApplyError115::DigestHistory)?;
            if let RootPlan::Checkpoint(kind) = plan {
                let (descriptors, linked_digest) = checkpoint(self, kind, &state_digest);
                self.raw_history
                    .publish_history_row(height, linked_digest, raw_leaves)
                    .ok_or(PostApplyError115::RawHistory)?;
                result = Some(PostApplyCheckpoint115 {
                    descriptors,
                    height,
                    linked_digest,
                    state_digest,
                });
            }
        }
        PostApplyCheckpoint115::write(result.as_ref(), &mut out)
            .ok_or(PostApplyError115::ReservedDescriptor)?;
        Ok(out)
    }
}

/// Diverging panic or allocation error triggered inside `0x5a04e40`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApplyBlockPanic115 {
    /// `freeze_height < state.height` (`exchange.rs:607:17`).
    FreezeHeightBelowState {
        freeze_height: u64,
        state_height: u64,
    },
    /// `freeze_height == state.height` (`engine.rs:168:13`).
    StateFrozen { height: u64 },
    /// `round <= parent_round` (`engine.rs:169:13`).
    NonAdvancingRound { round: u64, parent_round: u64 },
    /// `state.round != parent_round` (`engine.rs:170:13`).
    ParentRoundMismatch { state_round: u64, parent_round: u64 },
    /// `state.parent_time != block.parent_time` (`engine.rs:171:13`).
    ParentTimeMismatch {
        state_time: (u64, u64),
        parent_time: (u64, u64),
    },
    /// `header_actions != payload_actions` (`engine.rs:172:13`).
    ActionCountMismatch {
        header_actions: u64,
        payload_actions: u64,
    },
    /// `feature_tag != 3` (`engine.rs:175:17`).
    FeaturesNotOk { actual: u8 },
    /// `handle_alloc_error(align=8, size)` (`0x64df498`).
    AllocError { align: u64, size: u64 },
    /// Replay-mode `assert_eq!(state_height, replay_counter)` (`engine.rs:262:17`).
    ReplayHeightMismatch {
        state_height: u64,
        replay_counter: u64,
    },
    /// Quorum digest mismatch after `0x4e4a740` diagnostic save (`engine.rs:431:21`).
    DigestMismatch {
        quorum_height: u64,
        computed_digest: Digest,
        quorum_digest: Digest,
        state_height: u64,
    },
}

/// The four direct calls to the step recorder in `0x5a06600`.
/// Tag 0 belongs to the nested action helper and uses a separate timer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ApplyBlockStep115 {
    BeginBlock = 1,
    DeliverSignedActions = 2,
    EndBlock = 3,
    Commit = 4,
}

/// The qword and dword stored by the monotonic clock at `0x5a06629`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StepCheckpoint115 {
    pub seconds: u64,
    pub nanos: u32,
}

/// Ordered calls in the two apply bodies. A TLS read/write pair is one event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApplyBlockCallEvent115 {
    /// `0x5c842e0(1)`: entry monotonic clock sample.
    EntryClock { clock_id: u32 },
    /// `0x5b2a130` with the current tag and checkpoint before the recorder updates it.
    RecordStep {
        step: ApplyBlockStep115,
        checkpoint: StepCheckpoint115,
    },
    /// `0x150bfd0`: TLS block-depth increment (`before -> after`).
    TlsDepthInc { before: u64, after: u64 },
    /// `0x5483850`: `begin_block`.
    BeginBlock {
        clock_words: ClockWords,
        round: u64,
        is_replay: bool,
    },
    /// `0x64df480`: allocation for `vec_a` (`n << 5`), `vec_b` (`n * 40`), or quorum heights (`n << 3`).
    Alloc { bytes: u64 },
    /// `0x59ce450`: drop payload `IntoIter` after zipping `processed` pairs.
    DropPayloadIter { processed: u64 },
    /// `0x5486610`: `apply_actions` with the assembled 32-byte inputs.
    ApplyActions { inputs: Vec<PreparedActionInput> },
    /// `0x4e44ef0`: zip `vec_b` with `apply_actions` outputs.
    ZipActionResults {
        indexed_headers: Vec<IndexedHeaderRow>,
        result_len: u64,
    },
    /// `0x4dd0010`: insert/merge one 56-byte entry into `map_c`.
    MapInsert { key: u64, value: [u8; 56] },
    /// `0x5b232a0`: drop one 64-byte element of a replaced `Vec`.
    DropReplacedElem { index: u64 },
    /// `0x64df4a0`: deallocate a replaced `Vec` buffer (`cap << 6`).
    DeallocReplacedVec { bytes: u64 },
    /// `0x59d35b0`: drop merged-results `IntoIter`.
    DropMergedIter { consumed: u64 },
    /// `0x5b785d0`: build action summary from `L1MapIntoIter`.
    AfterActions {
        iter_tag: u64,
        map_state: ActionMapState,
    },
    /// `0x54897e0`: `end_block`.
    EndBlock { is_replay: bool },
    /// `0x150bfd0`: TLS block-depth decrement (`before -> after`).
    TlsDepthDec { before: u64, after: u64 },
    /// `0x64df9f0`: `Once::call_once` for static `0x64f01d8` (raw-hash quorum gate).
    OnceRawQuorum,
    /// `0x64e0990`: `Utc::now` for quorum warning log.
    UtcNowWarn,
    /// `0x64df9f0`: `Once::call_once` for static `0x64f01a8` (logger target gate).
    OnceWarnLogger,
    /// `0x64e0ae8`: emit quorum warning with collected heights.
    WarnQuorum { heights: Vec<u64> },
    /// `0x64df4a0`: deallocate formatted timestamp string if `0x64e0ae8` allocated one.
    DeallocWarnTimestamp { bytes: u64 },
    /// `0x64e0990` + `0x4e3a020`: record one quorum digest with timestamp.
    RecordQuorumDigest { height: u64, digest: Digest },
    /// `0x64df4a0`: deallocate quorum heights `Vec<u64>` (`len << 3`).
    DeallocQuorumHeights { bytes: u64 },
    /// `0x57f8bb0`: `VecDeque::binary_search_by_key` on `digest_history`.
    VecDequeSearch {
        height: u64,
        result: VecDequeSearchResult,
    },
    /// `0x4e4a740`: save bad ABCI state & EVM DB snapshot on digest mismatch.
    SaveBadAbciState {
        evm_db_path: &'static str,
        state_path: &'static str,
        flag: u32,
    },
    /// `0x64df4a0`: deallocate string returned by `0x4e4a740` if capacity is non-zero.
    DeallocSaveBadResult { bytes: u64 },
    /// `0x4de4a60`: `split_off` raw-hash history map at `watermark.saturating_add(1)`.
    SplitOffRawHistory { cutoff: u64 },
    /// `0x51e06d0`: drain one step of dropped `BTreeMap` raw-hash entries.
    DrainRawHistoryBTree { steps: u64 },
    /// `0x64df4a0`: deallocate dropped `VecDeque` raw-hash buffer (`cap * 40`).
    DeallocRawHistoryDeque { bytes: u64 },
    /// `0x4de5ad0`: `split_off` digest history map at `watermark.saturating_add(1)`.
    SplitOffDigestHistory { cutoff: u64 },
    /// `0x51e06d0`: drain one step of dropped `BTreeMap` digest entries.
    DrainDigestHistoryBTree { steps: u64 },
    /// `0x64df4a0`: deallocate dropped `VecDeque` digest buffer (`cap * 40`).
    DeallocDigestHistoryDeque { bytes: u64 },
    /// `0x5a07ec0`: `post_apply_block`.
    PostApplyBlock,
}

/// Complete observable outcome of one `apply_block_115` invocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApplyBlockOutcome115 {
    /// Normal 249-byte return payload or diverging panic/OOM.
    pub result: Result<ApplyBlockReturn115, ApplyBlockPanic115>,
    /// Ordered external callee trace.
    pub events: Vec<ApplyBlockCallEvent115>,
}

/// Output supplied by the `end_block` (`0x54897e0`) boundary hook.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndBlockHookOutput {
    /// Leading 24 bytes copied through to `[out + 0x30..+0x48]`.
    pub prefix: [u8; 24],
    /// Raw-hash quorum entries (104 B stride, updates `raw_hash_mode`).
    pub raw_quorum: Vec<QuorumEntry115>,
    /// ABCI-digest quorum entries (104 B stride, updates `digest_watermark`, logged & verified).
    pub digest_quorum: Vec<QuorumEntry115>,
}

/// Result returned by a `split_off` (`0x4de4a60` / `0x4de5ad0`) boundary hook.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SplitOffHookOutput {
    /// Replacement map installed back into `[engine + 0x3e0]` / `[engine + 0x400]`.
    pub kept: HistoryMapRepr,
    /// Number of non-zero drain steps returned by `0x51e06d0` when the old map is a `BTreeMap`.
    pub btree_drain_steps: u64,
}

/// Boundary hooks corresponding to the external direct & GOT callees of `#115` `0x5a04e40`.
pub trait ApplyBlockHooks115 {
    /// `0x5483850`: `begin_block` (may mutate `engine.state_height` / `freeze_height`).
    fn begin_block(
        &mut self,
        engine: &mut ApplyBlockEngine115,
        clock_words: ClockWords,
        round: u64,
        is_replay: bool,
    ) -> [u8; 24];

    /// `0x64df480`: return `false` to simulate OOM (`NULL`) for an allocation of `bytes`.
    fn alloc_ok(&mut self, _bytes: u64) -> bool {
        true
    }

    /// `0x5486610`: `apply_actions`, returning the length of its result vector.
    fn apply_actions(&mut self, inputs: &[PreparedActionInput]) -> u64;

    /// `0x4e44ef0`: zip `vec_b` with `apply_actions` outputs (`None` = `1 << 63` early stop).
    fn zip_action_results(
        &mut self,
        indexed_headers: &[IndexedHeaderRow],
        result_len: u64,
    ) -> Vec<Option<MergedActionEntry>>;

    /// `0x4dd0010`: insert/merge one entry into `map_c`, updating `map_state` and returning an
    /// optional replaced `Vec` to drop/deallocate.
    fn map_insert(
        &mut self,
        map_state: &mut ActionMapState,
        key: u64,
        value: &[u8; 56],
    ) -> Option<ReplacedActionVec>;

    /// `0x5b785d0`: summarize `map_c` into 24-byte `action_summary_out`.
    fn after_actions(&mut self, map_state: ActionMapState) -> [u8; 24];

    /// `0x54897e0`: `end_block` (may mutate `engine.state_height`, `freeze_height`, or
    /// `tls_block_depth`).
    fn end_block(
        &mut self,
        engine: &mut ApplyBlockEngine115,
        is_replay: bool,
    ) -> EndBlockHookOutput;

    /// Whether static `Once` at `0x64f01d8` is pending (non-zero).
    fn raw_quorum_once_pending(&self) -> bool {
        false
    }

    /// Whether static `Once` at `0x64f01a8` is pending (non-zero).
    fn warn_logger_once_pending(&self) -> bool {
        false
    }

    /// Optional allocated buffer capacity written to `[rsp + 0x10]` by `0x64e0ae8` (`None` keeps
    /// the `1 << 63` niche; `Some(0)` skips dealloc; `Some(cap)` deallocates `cap` bytes).
    fn warn_quorum_alloc_cap(&mut self, _heights: &[u64]) -> Option<u64> {
        None
    }

    /// `0x57f8bb0`: `VecDeque::binary_search_by_key` when `digest_history` is `VecDeque`.
    fn vecdeque_search(&mut self, entries: &[(u64, Digest)], height: u64) -> VecDequeSearchResult {
        match entries.binary_search_by_key(&height, |(k, _)| *k) {
            Ok(idx) => VecDequeSearchResult::Found(idx as u64),
            Err(_) => VecDequeSearchResult::NotFound,
        }
    }

    /// `0x4e4a740`: diagnostic snapshot save on digest mismatch, returning the capacity word of
    /// its result string (`0` skips dealloc).
    fn save_bad_abci_state(&mut self, _evm_db_path: &str, _state_path: &str, _flag: u32) -> u64 {
        0
    }

    /// `0x4de4a60`: `split_off` raw-hash history map at `cutoff`.
    /// Leave the discarded prefix in `current`, including any tree-to-ring conversion.
    fn split_off_raw_history(
        &mut self,
        current: &mut HistoryMapRepr,
        cutoff: u64,
    ) -> SplitOffHookOutput;

    /// `0x4de5ad0`: `split_off` digest history map at `cutoff`.
    /// Leave the discarded prefix in `current`, including any tree-to-ring conversion.
    fn split_off_digest_history(
        &mut self,
        current: &mut HistoryMapRepr,
        cutoff: u64,
    ) -> SplitOffHookOutput;

    /// `0x5a07ec0`: `post_apply_block` (may mutate `engine.freeze_height`).
    fn post_apply_block(&mut self, engine: &mut ApplyBlockEngine115) -> [u8; 128];
}

/// Additional boundaries in the monitored layout (`0x5a06600`).
///
/// The base hooks for begin, delivery, end, diagnostic save and post-apply
/// correspond to `0x5483f50`, `0x54864a0`, `0x5486720`, `0x4e46e40` and
/// `0x5a08720` in this layout. The feature byte is at +0x170a and the freeze
/// option at +0x1c58 in the state pointed to by the engine's +0x450 slot.
pub trait TimedApplyBlockHooks115: ApplyBlockHooks115 {
    /// `0x5c842e0` at entry, even if the block fails a guard or sampling is off.
    fn start_clock(&mut self, clock_id: u32) -> StepCheckpoint115;

    /// Reload the first word at state +0x12a0 after the preceding operation.
    fn observer_word(&self) -> u64;

    /// `0x5b2a130` consumes the previous checkpoint and restarts that timer.
    fn record_step(&mut self, step: ApplyBlockStep115, checkpoint: &mut StepCheckpoint115);
}

/// The cleanup pads in both apply bodies call `0x150d9b0` through GOT
/// `0x64e0ba8` if a helper unwinds before the ordinary depth decrement.
struct DepthGuard<'a> {
    engine: &'a mut ApplyBlockEngine115,
    armed: bool,
}

impl Drop for DepthGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.engine.tls_block_depth = self.engine.tls_block_depth.saturating_sub(1);
        }
    }
}

/// Compute the unsigned `u64` maximum height over a non-empty `QuorumEntry115` slice, matching
/// the 4x-unrolled + scalar loops at `0x5a05679..0x5a05787` and `0x5a05abb..0x5a05be7`.
fn max_quorum_height(entries: &[QuorumEntry115]) -> u64 {
    let mut best = entries[0].height;
    for entry in &entries[1..] {
        if entry.height >= best {
            best = entry.height;
        }
    }
    best
}

/// Apply with the monitored `0x5a06600..0x5a07eb6` layout. All four sites
/// share a checkpoint and each site independently tests for the absent niche.
pub fn apply_block_timed_115<H: TimedApplyBlockHooks115>(
    engine: &mut ApplyBlockEngine115,
    input: &ApplyBlockInput115,
    hooks: &mut H,
) -> ApplyBlockOutcome115 {
    let mut checkpoint = hooks.start_clock(1);
    apply_with_recorder(engine, input, hooks, |hooks, step, events| {
        if hooks.observer_word() != 0x8000_0000_0000_0001 {
            events.push(ApplyBlockCallEvent115::RecordStep { step, checkpoint });
            hooks.record_step(step, &mut checkpoint);
        }
    })
}

/// Apply with the `0x5a04e40..0x5a065f8` layout, which has no step recorder.
pub fn apply_block_115<H: ApplyBlockHooks115>(
    engine: &mut ApplyBlockEngine115,
    input: &ApplyBlockInput115,
    hooks: &mut H,
) -> ApplyBlockOutcome115 {
    apply_with_recorder(engine, input, hooks, |_, _, _| {})
}

fn apply_with_recorder<H: ApplyBlockHooks115>(
    engine: &mut ApplyBlockEngine115,
    input: &ApplyBlockInput115,
    hooks: &mut H,
    mut sample: impl FnMut(&mut H, ApplyBlockStep115, &mut Vec<ApplyBlockCallEvent115>),
) -> ApplyBlockOutcome115 {
    let mut events = Vec::new();

    // Stage 0: Entry monotonic clock sample (0x5a04e5f: mov edi, 1; call 0x5c842e0).
    events.push(ApplyBlockCallEvent115::EntryClock { clock_id: 1 });

    // Capture initial freeze_height before guards (0x5a04ec3..0x5a04ed0).
    let initial_freeze = engine.freeze_height;

    // Stage 1: Six ordered pre-execution guards (0x5a04ed1..0x5a04f5e).
    if let Some(freeze_height) = initial_freeze {
        if freeze_height < engine.state_height {
            return ApplyBlockOutcome115 {
                result: Err(ApplyBlockPanic115::FreezeHeightBelowState {
                    freeze_height,
                    state_height: engine.state_height,
                }),
                events,
            };
        }
        if freeze_height == engine.state_height {
            return ApplyBlockOutcome115 {
                result: Err(ApplyBlockPanic115::StateFrozen {
                    height: engine.state_height,
                }),
                events,
            };
        }
    }
    if input.round <= input.parent_round {
        return ApplyBlockOutcome115 {
            result: Err(ApplyBlockPanic115::NonAdvancingRound {
                round: input.round,
                parent_round: input.parent_round,
            }),
            events,
        };
    }
    if engine.state_round != input.parent_round {
        return ApplyBlockOutcome115 {
            result: Err(ApplyBlockPanic115::ParentRoundMismatch {
                state_round: engine.state_round,
                parent_round: input.parent_round,
            }),
            events,
        };
    }
    if engine.state_parent_time != input.parent_time {
        return ApplyBlockOutcome115 {
            result: Err(ApplyBlockPanic115::ParentTimeMismatch {
                state_time: engine.state_parent_time,
                parent_time: input.parent_time,
            }),
            events,
        };
    }
    if input.header_action_count != input.payload_action_count {
        return ApplyBlockOutcome115 {
            result: Err(ApplyBlockPanic115::ActionCountMismatch {
                header_actions: input.header_action_count,
                payload_actions: input.payload_action_count,
            }),
            events,
        };
    }
    if engine.feature_tag != REQUIRED_CHAIN_TAG {
        return ApplyBlockOutcome115 {
            result: Err(ApplyBlockPanic115::FeaturesNotOk {
                actual: engine.feature_tag,
            }),
            events,
        };
    }

    // Stage 2: TLS block-depth guard & begin_block (0x5a04f6f..0x5a04fee).
    let entered_replay = engine.raw_hash_mode.is_replay();
    if !entered_replay {
        let before = engine.tls_block_depth;
        let after = before.saturating_add(1);
        engine.tls_block_depth = after;
        events.push(ApplyBlockCallEvent115::TlsDepthInc { before, after });
    }
    let mut depth = DepthGuard {
        engine,
        armed: !entered_replay,
    };
    let begin_is_replay = depth.engine.raw_hash_mode.is_replay();
    events.push(ApplyBlockCallEvent115::BeginBlock {
        clock_words: input.clock_words,
        round: input.round,
        is_replay: begin_is_replay,
    });
    let begin_block_out = hooks.begin_block(
        depth.engine,
        input.clock_words,
        input.round,
        begin_is_replay,
    );
    sample(hooks, ApplyBlockStep115::BeginBlock, &mut events);

    // Stage 3: Pre-allocate vec_a (n << 5) & vec_b (n * 40), zip header/payload rows (0x5a04fee..0x5a052f2).
    let action_count = input.header_action_count;
    if action_count != 0 {
        let vec_a_bytes = action_count.wrapping_shl(5);
        events.push(ApplyBlockCallEvent115::Alloc { bytes: vec_a_bytes });
        if !hooks.alloc_ok(vec_a_bytes) {
            // This hook models a diverging allocation failure, prior to any unwind.
            depth.armed = false;
            return ApplyBlockOutcome115 {
                result: Err(ApplyBlockPanic115::AllocError {
                    align: 8,
                    size: vec_a_bytes,
                }),
                events,
            };
        }
        let vec_b_bytes = action_count.wrapping_mul(40);
        events.push(ApplyBlockCallEvent115::Alloc { bytes: vec_b_bytes });
        if !hooks.alloc_ok(vec_b_bytes) {
            // This hook models a diverging allocation failure, prior to any unwind.
            depth.armed = false;
            return ApplyBlockOutcome115 {
                result: Err(ApplyBlockPanic115::AllocError {
                    align: 8,
                    size: vec_b_bytes,
                }),
                events,
            };
        }
    }

    let mut vec_a = Vec::with_capacity(action_count as usize);
    let mut vec_b = Vec::with_capacity(action_count as usize);
    for idx in 0..action_count as usize {
        let Some(payload_words) = input.payload_rows[idx] else {
            break;
        };
        let hdr = input.header_rows[idx];
        vec_b.push(IndexedHeaderRow {
            index: idx as u64,
            prefix: hdr.prefix,
        });
        vec_a.push(PreparedActionInput {
            data_ptr: hdr.arc_ptr.wrapping_add(ACTION_ARC_DATA_OFFSET),
            payload_words,
        });
    }
    events.push(ApplyBlockCallEvent115::DropPayloadIter {
        processed: vec_a.len() as u64,
    });
    events.push(ApplyBlockCallEvent115::ApplyActions {
        inputs: vec_a.clone(),
    });
    let action_result_len = hooks.apply_actions(&vec_a);
    sample(hooks, ApplyBlockStep115::DeliverSignedActions, &mut events);

    // Stage 4: Zip vec_b with action results, accumulate into map_c, call after_actions (0x5a052f2..0x5a05596).
    events.push(ApplyBlockCallEvent115::ZipActionResults {
        indexed_headers: vec_b.clone(),
        result_len: action_result_len,
    });
    let merged = hooks.zip_action_results(&vec_b, action_result_len);
    // Initial map_c at 0x5a0509c..0x5a050c0: (cap=0, ptr=8, head=0, len=0) -> VecDeque.
    let mut map_state = ActionMapState::VecDeque {
        cap: 0,
        ptr: 8,
        head: 0,
        len: 0,
    };
    let mut consumed = 0_u64;
    for maybe_entry in &merged {
        consumed += 1;
        let Some(entry) = maybe_entry else {
            break;
        };
        events.push(ApplyBlockCallEvent115::MapInsert {
            key: entry.key,
            value: entry.value,
        });
        if let Some(replaced) = hooks.map_insert(&mut map_state, entry.key, &entry.value) {
            for elem_idx in 0..replaced.len {
                events.push(ApplyBlockCallEvent115::DropReplacedElem { index: elem_idx });
            }
            if replaced.cap != 0 {
                events.push(ApplyBlockCallEvent115::DeallocReplacedVec {
                    bytes: replaced.cap.wrapping_shl(6),
                });
            }
        }
    }
    events.push(ApplyBlockCallEvent115::DropMergedIter { consumed });
    events.push(ApplyBlockCallEvent115::AfterActions {
        iter_tag: map_state.into_iter_tag(),
        map_state,
    });
    let action_summary_out = hooks.after_actions(map_state);

    // Stage 5: end_block & TLS block-depth decrement (0x5a05596..0x5a055de).
    let end_is_replay = depth.engine.raw_hash_mode.is_replay();
    events.push(ApplyBlockCallEvent115::EndBlock {
        is_replay: end_is_replay,
    });
    let end_block_out = hooks.end_block(depth.engine, end_is_replay);
    depth.armed = false;
    drop(depth);
    if !entered_replay {
        let before = engine.tls_block_depth;
        let after = before.saturating_sub(1);
        engine.tls_block_depth = after;
        events.push(ApplyBlockCallEvent115::TlsDepthDec { before, after });
    }

    sample(hooks, ApplyBlockStep115::EndBlock, &mut events);

    // Stage 6: Replay-mode height assertion vs normal quorum/digest/prune (0x5a055de..0x5a05fc1).
    let post_end_height = engine.state_height;
    if engine.raw_hash_mode.is_replay() {
        engine.replay_counter = engine.replay_counter.wrapping_add(1);
        if post_end_height != engine.replay_counter {
            return ApplyBlockOutcome115 {
                result: Err(ApplyBlockPanic115::ReplayHeightMismatch {
                    state_height: post_end_height,
                    replay_counter: engine.replay_counter,
                }),
                events,
            };
        }
    } else {
        // 6.1: Update raw-hash watermark from end_block.raw_quorum (0x5a05649..0x5a057a7).
        if !end_block_out.raw_quorum.is_empty() {
            if hooks.raw_quorum_once_pending() {
                events.push(ApplyBlockCallEvent115::OnceRawQuorum);
            }
            let batch_max = max_quorum_height(&end_block_out.raw_quorum);
            engine.raw_hash_mode.observe_max(batch_max);
        }

        // 6.2 & 6.3: Process end_block.digest_quorum (0x5a057a7..0x5a05e40).
        if !end_block_out.digest_quorum.is_empty() {
            let heights_bytes = (end_block_out.digest_quorum.len() as u64).wrapping_shl(3);
            events.push(ApplyBlockCallEvent115::Alloc {
                bytes: heights_bytes,
            });
            if !hooks.alloc_ok(heights_bytes) {
                return ApplyBlockOutcome115 {
                    result: Err(ApplyBlockPanic115::AllocError {
                        align: 8,
                        size: heights_bytes,
                    }),
                    events,
                };
            }
            let heights: Vec<u64> = end_block_out
                .digest_quorum
                .iter()
                .map(|entry| entry.height)
                .collect();
            events.push(ApplyBlockCallEvent115::UtcNowWarn);
            if hooks.warn_logger_once_pending() {
                events.push(ApplyBlockCallEvent115::OnceWarnLogger);
            }
            events.push(ApplyBlockCallEvent115::WarnQuorum {
                heights: heights.clone(),
            });
            if let Some(cap) = hooks.warn_quorum_alloc_cap(&heights)
                && cap != 0
            {
                events.push(ApplyBlockCallEvent115::DeallocWarnTimestamp { bytes: cap });
            }

            // Update digest watermark using unsigned u64 max (0x5a05aad..0x5a05c14).
            let batch_max = max_quorum_height(&end_block_out.digest_quorum);
            engine.digest_watermark = Some(match engine.digest_watermark {
                Some(prev) if batch_max < prev => prev,
                _ => batch_max,
            });

            // Record each digest with timestamp via 0x4e3a020 (0x5a05c14..0x5a05c6c).
            for entry in &end_block_out.digest_quorum {
                events.push(ApplyBlockCallEvent115::RecordQuorumDigest {
                    height: entry.height,
                    digest: entry.digest,
                });
            }
            events.push(ApplyBlockCallEvent115::DeallocQuorumHeights {
                bytes: heights_bytes,
            });

            // Verify each quorum digest against engine.digest_history (0x5a05c8d..0x5a05e40).
            let verify_state_height = engine.state_height;
            for entry in &end_block_out.digest_quorum {
                let local_digest = match &engine.digest_history {
                    HistoryMapRepr::BTree {
                        has_root, entries, ..
                    } => {
                        if *has_root {
                            entries.get(&entry.height).copied()
                        } else {
                            None
                        }
                    }
                    HistoryMapRepr::VecDeque { entries, .. } => {
                        let search = hooks.vecdeque_search(entries, entry.height);
                        events.push(ApplyBlockCallEvent115::VecDequeSearch {
                            height: entry.height,
                            result: search,
                        });
                        match search {
                            VecDequeSearchResult::Found(idx) if (idx as usize) < entries.len() => {
                                Some(entries[idx as usize].1)
                            }
                            _ => None,
                        }
                    }
                };
                if let Some(computed_digest) = local_digest
                    && computed_digest != entry.digest
                {
                    events.push(ApplyBlockCallEvent115::SaveBadAbciState {
                        evm_db_path: BAD_EVM_DB_PATH,
                        state_path: BAD_ABCI_STATE_PATH,
                        flag: 1,
                    });
                    let cap = hooks.save_bad_abci_state(BAD_EVM_DB_PATH, BAD_ABCI_STATE_PATH, 1);
                    if cap != 0 {
                        events.push(ApplyBlockCallEvent115::DeallocSaveBadResult { bytes: cap });
                    }
                    return ApplyBlockOutcome115 {
                        result: Err(ApplyBlockPanic115::DigestMismatch {
                            quorum_height: entry.height,
                            computed_digest,
                            quorum_digest: entry.digest,
                            state_height: verify_state_height,
                        }),
                        events,
                    };
                }
            }
        }

        // 6.4: Prune raw_history when raw_hash_mode is Some(wm) (0x5a0580d..0x5a05ea0).
        if let EngineWatermarkMode::Some(wm) = engine.raw_hash_mode {
            let cutoff = wm.saturating_add(1);
            events.push(ApplyBlockCallEvent115::SplitOffRawHistory { cutoff });
            let split = hooks.split_off_raw_history(&mut engine.raw_history, cutoff);
            match &engine.raw_history {
                HistoryMapRepr::BTree { .. } => {
                    events.push(ApplyBlockCallEvent115::DrainRawHistoryBTree {
                        steps: split.btree_drain_steps,
                    });
                }
                HistoryMapRepr::VecDeque { cap, .. } => {
                    if *cap != 0 {
                        events.push(ApplyBlockCallEvent115::DeallocRawHistoryDeque {
                            bytes: cap.wrapping_mul(40),
                        });
                    }
                }
            }
            engine.raw_history = split.kept;
        }

        // 6.5: Prune digest_history when digest_watermark is Some(wm) (0x5a05ea1..0x5a05fc1).
        if let Some(wm) = engine.digest_watermark {
            let cutoff = wm.saturating_add(1);
            events.push(ApplyBlockCallEvent115::SplitOffDigestHistory { cutoff });
            let split = hooks.split_off_digest_history(&mut engine.digest_history, cutoff);
            match &engine.digest_history {
                HistoryMapRepr::BTree { .. } => {
                    events.push(ApplyBlockCallEvent115::DrainDigestHistoryBTree {
                        steps: split.btree_drain_steps,
                    });
                }
                HistoryMapRepr::VecDeque { cap, .. } => {
                    if *cap != 0 {
                        events.push(ApplyBlockCallEvent115::DeallocDigestHistoryDeque {
                            bytes: cap.wrapping_mul(40),
                        });
                    }
                }
            }
            engine.digest_history = split.kept;
        }
    }

    // Stage 7: post_apply_block, freeze_changed, and 249-byte return struct (0x5a05fc1..0x5a060eb).
    events.push(ApplyBlockCallEvent115::PostApplyBlock);
    let post_apply_out = hooks.post_apply_block(engine);
    let freeze_changed = initial_freeze != engine.freeze_height;
    sample(hooks, ApplyBlockStep115::Commit, &mut events);

    ApplyBlockOutcome115 {
        result: Ok(ApplyBlockReturn115 {
            begin_block_out,
            action_summary_out,
            end_block_prefix: end_block_out.prefix,
            end_block_raw_quorum_len: end_block_out.raw_quorum.len() as u64,
            end_block_digest_quorum_len: end_block_out.digest_quorum.len() as u64,
            post_apply_out,
            freeze_changed,
        }),
        events,
    }
}
