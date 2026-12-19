//! Daily settlement of ledger word `T` of token 0 in the reassess drivers of node #115.
//!
//! The drivers `0x54c7b10`, its twin `0x54c6f10` (the same 650 instructions with the user index
//! `0xb70` higher) and `0x2bed270` apply each batch of 0x98-byte records returned by the fee
//! selection to the user index at exchange `+0x888` (fee tracker `user_states`). Per record, in
//! order:
//!
//! - tag 3 is the end of the batch (`cmpb $3`);
//! - the user is found by its 20-byte address (record `+0x80`) or appended to the index with an
//!   empty ledger; its value word 0 becomes 1 and words 1..16 take record `+0x08..+0x80`
//!   (`0x54c8213`): user field `F` becomes `Some`;
//! - tag 2 stops there (`0x54c8283`);
//! - otherwise the cell of token 0 of the user's ledger `"T"` (value `+0xa0`, entry
//!   `0x3cd7aa0` with `xorl %edx,%edx`) is taken, created zeroed when absent. With tag bit 0 set,
//!   cell word `T` is added to word `U` (saturating, one report) and nothing is carried; with bit
//!   0 clear, `T` is carried. `T` becomes 0 either way, the record dword `+4` is stored in the
//!   user field `l` (value `+0xc0`) and the carried amount is added to a running total
//!   (saturating, one report).
//!
//! After the last batch a non-zero total is added to key 0 of exchange `+0x5b0`
//! (`0x54c85ab..0x54c85e5`), which is `scl.token_fees_collected`: the ExchangeCompact serializer
//! `0x3c2e340` writes `"scl"` from `+0x80` and `0x3bfd020` writes `"token_fees_collected"` from
//! `+0x530`. All reports use Location `0x6487460` (`l1/src/qtys/mod.rs:835:1`).
//!
//! What the tags mean is not established here: the selection `0x54c2af0` stores tag 2 when the
//! user has no trial date (`0x54c3d4d`), tag 1 at `0x54c3e73` and tag 0 at `0x54c3e66`.
//! `RE-004-i3913-daily-ledger-settlement` runs the apply loop and the final credit of
//! `0x54c7b10` and `0x54c6f10` as target code; [`apply_batch`] and [`credit_collected`]
//! reproduce every interpreted case.

use std::collections::{BTreeMap, VecDeque};

use node115_assets::qtys::{OverflowKind, OverflowSink};

use crate::daily_credit::{RING_TO_TREE_AT, TREE_TO_RING_BELOW};
use crate::token_state::UserTokenState;

pub type Address = [u8; 20];

/// The only token the drivers settle (`0x54c829f` `xorl %edx,%edx` before the ledger entry).
pub const SETTLED_TOKEN: u64 = 0;

/// The tag that ends a batch (`0x54c8046` `cmpb $3`).
pub const END_TAG: u8 = 3;

/// The tag that only replaces `F` (`0x54c8283` `cmpb $2`).
pub const FEE_STATE_ONLY_TAG: u8 = 2;

/// User field `"T"`: a deque of rows in key order, or a B-tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenStates {
    Deque(VecDeque<(u64, UserTokenState)>),
    Tree(BTreeMap<u64, UserTokenState>),
}

impl Default for TokenStates {
    fn default() -> Self {
        TokenStates::Deque(VecDeque::new())
    }
}

impl TokenStates {
    /// The cell of `key`, created zeroed when absent (`0x3cd7aa0` + `0x3f14bc0`). A tree under
    /// 32 rows becomes a deque first; a deque without the key that holds 64 rows becomes a tree.
    pub fn entry(&mut self, key: u64) -> &mut UserTokenState {
        if let TokenStates::Tree(tree) = self
            && tree.len() < TREE_TO_RING_BELOW
        {
            let ring: VecDeque<_> = std::mem::take(tree).into_iter().collect();
            *self = TokenStates::Deque(ring);
        }
        let mut promote = None;
        let slot = match &mut *self {
            TokenStates::Deque(ring) => match ring.binary_search_by(|row| row.0.cmp(&key)) {
                Ok(at) => Some(at),
                Err(at) if ring.len() < RING_TO_TREE_AT => {
                    ring.insert(at, (key, UserTokenState::default()));
                    Some(at)
                }
                Err(_) => {
                    promote = Some(std::mem::take(ring).into_iter().collect::<BTreeMap<_, _>>());
                    None
                }
            },
            TokenStates::Tree(_) => None,
        };
        if let Some(tree) = promote {
            *self = TokenStates::Tree(tree);
        }
        match (self, slot) {
            (TokenStates::Deque(ring), Some(at)) => &mut ring[at].1,
            (TokenStates::Tree(tree), None) => tree.entry(key).or_default(),
            _ => unreachable!("a deque always yields an index and a tree never does"),
        }
    }

    pub fn is_tree(&self) -> bool {
        matches!(self, TokenStates::Tree(_))
    }

    /// Rows in ascending key order.
    pub fn rows(&self) -> Vec<(u64, UserTokenState)> {
        match self {
            TokenStates::Deque(ring) => ring.iter().copied().collect(),
            TokenStates::Tree(tree) => tree.iter().map(|(k, v)| (*k, *v)).collect(),
        }
    }

    /// Mutable cells in the order of the iterator `0x4506370`: a deque from its head, a tree by
    /// ascending key.
    pub fn iter_mut(&mut self) -> Box<dyn Iterator<Item = (u64, &mut UserTokenState)> + '_> {
        match self {
            TokenStates::Deque(ring) => Box::new(ring.iter_mut().map(|(k, v)| (*k, v))),
            TokenStates::Tree(tree) => Box::new(tree.iter_mut().map(|(k, v)| (*k, v))),
        }
    }
}

/// One 0x98-byte record of a batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReassessRecord {
    /// Byte `+0`.
    pub tag: u8,
    /// Dword `+4`, stored in user field `l` for tags other than 2.
    pub l: u32,
    /// `+0x08..+0x80`, copied to user field `F`.
    pub fee_state: [u64; 15],
    /// `+0x80`.
    pub user: Address,
}

/// The part of a `user_states` value that the drivers write.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserEntry {
    /// Field `F` (value `+0`, `Some` when word 0 is 1).
    pub fee_state: Option<[u64; 15]>,
    /// Field `"T"` (value `+0xa0`).
    pub tokens: TokenStates,
    /// Field `l` (value `+0xc0`).
    pub l: u32,
}

fn saturating_add(left: u64, right: u64, sink: &mut impl OverflowSink) -> u64 {
    left.checked_add(right).unwrap_or_else(|| {
        sink.report(OverflowKind::UnsignedAdd);
        u64::MAX
    })
}

/// Applies one batch to the user index (kept in insertion order) and returns the running total,
/// starting from `carry`, the total of the earlier batches.
pub fn apply_batch(
    users: &mut Vec<(Address, UserEntry)>,
    records: &[ReassessRecord],
    carry: u64,
    sink: &mut impl OverflowSink,
) -> u64 {
    let mut total = carry;
    for record in records {
        if record.tag == END_TAG {
            break;
        }
        let at = match users.iter().position(|(user, _)| *user == record.user) {
            Some(at) => at,
            None => {
                users.push((record.user, UserEntry::default()));
                users.len() - 1
            }
        };
        let entry = &mut users[at].1;
        entry.fee_state = Some(record.fee_state);
        if record.tag == FEE_STATE_ONLY_TAG {
            continue;
        }
        let cell = entry.tokens.entry(SETTLED_TOKEN);
        let carried = if record.tag & 1 != 0 {
            cell.u = saturating_add(cell.u, cell.t, sink);
            0
        } else {
            cell.t
        };
        cell.t = 0;
        entry.l = record.l;
        total = saturating_add(total, carried, sink);
    }
    total
}

/// The credit after the last batch: a non-zero total is added to token 0 of
/// `token_fees_collected`, which gains the key when absent.
pub fn credit_collected(
    collected: &mut BTreeMap<u64, u64>,
    total: u64,
    sink: &mut impl OverflowSink,
) {
    if total == 0 {
        return;
    }
    let amount = collected.entry(SETTLED_TOKEN).or_insert(0);
    *amount = saturating_add(*amount, total, sink);
}
