// SPDX-License-Identifier: MIT
#![allow(dead_code)]
#[cfg(not(test))]
mod jem;
mod keys;
mod l1_map;
use keys::Hip3DeployActionVariant as Key;
use l1_map::{Entry, L1Map};

type Value = std::collections::BTreeSet<[u8; 20]>;

#[unsafe(no_mangle)]
pub fn lookup(m: &mut L1Map<Key, Value>, key: Key) -> Entry<'_, Key, Value> {
    m.entry(key)
}

#[cfg(not(control))]
#[unsafe(no_mangle)]
pub fn step(i: &mut std::collections::btree_set::IntoIter<[u8; 20]>) -> Option<[u8; 20]> {
    i.next()
}

#[cfg(test)]
mod tests {
    use super::*;
    use keys::StarAction::*;

    #[test]
    fn actions_and_entry_tags() {
        use Key::*;
        let actions = [
            RegisterAsset,
            Key::SetOracle,
            InsertMarginTable,
            SetFeeRecipient,
            HaltTrading,
            SetMarginTableIds,
            SetOpenInterestCaps,
            SetFundingMultipliers,
            SetMarginModes,
            SetDeployerFees,
            SetFundingInterestRates,
            DisableDex,
            SetPerpAnnotation,
            MigrateDexQuoteToken,
            SetFundingClamps,
            Star(ModifyApproval),
            Star(ModifyBackstopLiquidatorApproval),
            Star(SetReduceOnly),
            Star(Cancel),
            Star(CancelAll),
            Star(Order),
            Star(SendAsset),
            Star(keys::StarAction::SetOracle),
        ];
        assert_eq!(size_of::<(Key, Value)>(), 32);
        let mut m = L1Map::new();
        for (i, &key) in actions.iter().enumerate().rev() {
            assert_eq!(
                unsafe { std::mem::transmute::<Key, u8>(key) },
                ((i + 8) % 23) as u8
            );
            let miss = lookup(&mut m, key);
            assert!(matches!(miss, Entry::Vacant(_)));
            miss.or_default().insert([i as u8; 20]);
        }
        assert!(!m.is_large());
        for (i, (k, value)) in m.iter().enumerate() {
            assert!(*k == actions[i]);
            assert_eq!(value.len(), 1);
            assert!(value.contains(&[i as u8; 20]));
        }
        let L1Map::Small(rows) = m else { panic!() };
        let mut m = L1Map::Large(rows.into_iter().collect());
        assert!(matches!(lookup(&mut m, Key::SetOracle), Entry::Occupied(_)));
        assert!(!m.is_large());
        assert_eq!(m.len(), 23);
        assert!(
            lookup(&mut m, Key::SetOracle)
                .or_default()
                .contains(&[1; 20])
        );
    }

    #[test]
    fn empty_tree_vacancy() {
        let mut m = L1Map::Large(Default::default());
        assert!(matches!(lookup(&mut m, Key::SetOracle), Entry::Vacant(_)));
        assert!(!m.is_large() && m.is_empty());
    }
}
