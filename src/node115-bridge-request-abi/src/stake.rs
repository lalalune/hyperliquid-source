//! Projected history for the tag-one path, using initialized entries only.
extern crate alloc;
use self::alloc::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use crate::{SelectionUpdate, WithdrawalInputs, WithdrawalKey, WithdrawalStore, WithdrawalWeights};

type Address = [u8; 20];

/// Stake rows within one validator. Ring addresses must be unique and sorted.
pub enum WithdrawalStakes {
    Tree(BTreeMap<Address, u64>),
    Ring(VecDeque<(Address, u64)>),
}

/// Logical epoch and validator lookups. Other snapshot fields are omitted.
pub type WithdrawalHistory = BTreeMap<u64, BTreeMap<[u8; 32], WithdrawalStakes>>;

enum Entries<'a> {
    Tree(btree_map::Iter<'a, Address, u64>),
    Ring(vec_deque::Iter<'a, (Address, u64)>),
}
impl<'a> Iterator for Entries<'a> {
    type Item = (&'a Address, &'a u64);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Tree(t) => next_tree(t),
            Self::Ring(r) => r.next().map(|(k, v)| (k, v)),
        }
    }
}

// Isolate the allocation library iterator called at 0x4351f13.
#[inline(never)]
fn next_tree<'a>(t: &mut btree_map::Iter<'a, Address, u64>) -> Option<(&'a Address, &'a u64)> {
    t.next()
}

#[inline(never)]
fn withdrawal_stake(entries: Entries<'_>) -> u64 {
    let mut total = 0u64;
    for (_, weight) in entries {
        total = total.saturating_add(*weight);
    }
    total
}

impl WithdrawalStakes {
    /// Per-validator saturation precedes the checked quorum sums.
    pub fn weight(&self) -> u64 {
        withdrawal_stake(match self {
            Self::Tree(t) => Entries::Tree(t.iter()),
            Self::Ring(r) => Entries::Ring(r.iter()),
        })
    }
}

impl WithdrawalInputs {
    /// Use history+0x58 for both signer admission and quorum on a stable
    /// history. The pair and empty-secondary preconditions of
    /// apply_active_snapshot still apply.
    pub fn apply_withdrawal_history(
        &self,
        selection: &mut Option<WithdrawalKey>,
        store: &mut WithdrawalStore,
        history: &WithdrawalHistory,
        active_epoch: u64,
        output: &mut [u8; 112],
    ) -> Option<SelectionUpdate> {
        let active = history.get(&active_epoch);
        self.apply_paired(
            selection,
            store,
            |key| active.is_some_and(|snapshot| snapshot.contains_key(key)),
            {
                let mut weights = None;
                move |rows| {
                    let Some(snapshot) = active else { return false };
                    let projected = weights.get_or_insert_with(|| {
                        snapshot
                            .iter()
                            .map(|(key, stakes)| (*key, stakes.weight()))
                            .collect::<WithdrawalWeights>()
                    });
                    rows.has_withdrawal_quorum(projected)
                }
            },
            output,
        )
    }
}

/// Initialized validator fields for the active-epoch queries. The address
/// belongs to the validator, independently of the addresses in its stakes.
pub type WithdrawalValidators = BTreeMap<[u8; 32], (Address, WithdrawalStakes)>;

/// Logical projection of sorted, unique epoch and validator keys.
#[derive(Default)]
pub struct WithdrawalRoster(pub BTreeMap<u64, WithdrawalValidators>);

impl WithdrawalRoster {
    /// Project the writes of 0x36ca5b0 into the caller's initialized scratch
    /// image. Only errors forward this entire image at 0x44d75d9.
    pub fn resolve_signer(&self, epoch: u64, address: &Address, scratch: &mut [u8; 112]) {
        let Some(validators) = self.0.get(&epoch) else {
            scratch[..2].copy_from_slice(&0x9bu16.to_le_bytes());
            scratch[8..16].fill(0);
            return;
        };
        // Both native walks retain the last equal address in key order.
        if let Some((key, _)) = validators.iter().rfind(|(_, (a, _))| a == address) {
            scratch[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
            scratch[2..34].copy_from_slice(key);
        } else {
            scratch[..2].copy_from_slice(&0x2bu16.to_le_bytes());
        }
    }
}
