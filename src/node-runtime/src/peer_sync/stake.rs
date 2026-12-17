//! Stake history payloads for checkpoint initialization and replay publication.
//! The selectors and scaling operate on raw keys. Only the last step resolves signers.

use crate::home_node::HomeNodeState;
use node115_nested_certificate_decision::{
    sigmap::Address,
    stake::{StakeMap, StakeSet},
};
use node115_stake_predicate::Row;
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

/// Live fields of the payload passed to 0x4dff980, after the round word.
#[derive(Debug, Default)]
pub struct NvStakeSnapshot {
    pub limit: Option<u64>,
    pub weights: BTreeMap<Address, u64>,
    pub validators: BTreeSet<Address>,
}

impl NvStakeSnapshot {
    /// The history walkers skip empty sources, even if the separate validator
    /// set is populated. A nonempty source with no eligible keys still projects.
    pub fn history_value(
        &self,
        home: &HomeNodeState,
        minimum: u64,
        self_delegations: &BTreeMap<Address, u64>,
    ) -> Option<StakeSet> {
        (!self.weights.is_empty()).then(|| self.project(home, minimum, self_delegations))
    }

    // 0x4224b30 also feeds the IP builder without projecting validators.
    pub(super) fn project_weights(
        &self,
        home: &HomeNodeState,
        minimum: u64,
        self_delegations: &BTreeMap<Address, u64>,
    ) -> BTreeMap<Address, u64> {
        let keys = home.execution_keys();
        let mut rows: Vec<_> = self.weights.iter().map(|(&k, &v)| (k, v)).collect();
        rows.sort_unstable_by_key(|&(k, v)| (!keys.contains(&k), Reverse(v), k));
        let mut selected: BTreeMap<_, _> = rows
            .into_iter()
            .filter(|(k, _)| {
                home.signers.get(k).is_some()
                    && (keys.contains(k)
                        || minimum == 0
                        || self_delegations.get(k).is_some_and(|&v| v >= minimum))
            })
            .take(self.limit.unwrap_or(u64::MAX) as usize)
            .collect();
        if selected.values().all(|&w| w == 0) {
            for (key, w) in &mut selected {
                *w = u64::from(keys.contains(key));
            }
        }
        scale(&mut selected, &keys);

        // 0x3dbfff0 and 0x37bf830 remap independently. The last raw key
        // for a signer wins the weight collision, even when weights differ.
        let resolve = |k: &Address| home.signers.get(k).copied().unwrap_or(*k);
        let mut weights = BTreeMap::new();
        for (key, weight) in selected {
            weights.insert(resolve(&key), weight);
        }
        weights
    }

    /// Project one payload. For each raw key k, self_delegations supplies
    /// the optional value of the nested lookup [k][k] at context +0xf0.
    pub fn project(
        &self,
        home: &HomeNodeState,
        minimum: u64,
        self_delegations: &BTreeMap<Address, u64>,
    ) -> StakeSet {
        let weights = self.project_weights(home, minimum, self_delegations);
        let len = weights.len();
        let stakes = if len <= 64 {
            let rows = weights
                .into_iter()
                .map(|(key, weight)| Row { key, weight })
                .collect();
            StakeMap::ring(rows, 0, len).expect("sorted signer rows")
        } else {
            StakeMap::Tree(weights)
        };
        let validators: BTreeSet<_> = self
            .validators
            .iter()
            .map(|k| home.signers.get(k).copied().unwrap_or(*k))
            .collect();
        StakeSet {
            stakes,
            validator_count: validators.len() as u64,
            validators,
        }
    }
}

fn scale(weights: &mut BTreeMap<Address, u64>, keys: &BTreeSet<Address>) {
    // 0x4225039 checks the whole sum before the first write.
    let Some(sum) = weights.values().copied().try_fold(0u64, u64::checked_add) else {
        return;
    };
    if sum == 0 && !weights.is_empty() {
        return;
    }
    let (mut total, mut special, mut largest) = (0, 0, 0);
    for (k, w) in weights.iter_mut() {
        // 0x42252a4 exits with the already scaled prefix intact.
        let Some(product) = w.checked_mul(1000) else {
            return;
        };
        *w = product / sum;
        total += *w;
        if keys.contains(k) {
            special += *w;
            largest = largest.max(*w);
        }
    }

    // All scaled sums are at most 1000. 0x4225406 skips the adjustment
    // on underflow, before the increment and ceiling division.
    if let Some(diff) = (3 * largest + 2 * total).checked_sub(3 * special) {
        let bonus = (diff + 1).div_ceil(keys.len() as u64 - 3);
        for &key in keys {
            *weights.entry(key).or_default() += bonus;
        }
    }
}
