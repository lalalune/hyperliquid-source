
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    #[test]
    fn named_and_positional() {
        let id = MarginTableId(std::num::NonZeroU32::new(1).unwrap());
        let table = MarginTable {
            description: "one".into(),
            margin_tiers: L1Map::Small(VecDeque::new()),
            collateral_token: Token(128),
        };
        let small = L1Map::Small(VecDeque::from([(id, table.clone())]));
        let large = L1Map::Large(BTreeMap::from([(id, table)]));
        let mut first = None;
        for map in [small, large] {
            let value = PerpMeta {
                universe: vec![],
                pdi: Pdi(127),
                margin_table_id_to_margin_table: map,
                collateral_token: Token(128),
                collateral_token_name: TokenName("x".into()),
            };
            let named = rmp_serde::to_vec_named(&value).unwrap();
            let seq = rmp_serde::to_vec(&value).unwrap();
            assert!(named.starts_with(b"\x85\xa8universe\x90\xa3pdi\x7f\xbamarginTableIdToMarginTable\x91\x92\x01"));
            assert!(seq.starts_with(&[0x95, 0x90, 127, 0x91, 0x92, 1]));
            if let Some(old) = first.as_ref() {
                assert_eq!(old, &(named, seq));
            } else {
                first = Some((named, seq));
            }
        }
    }
}
