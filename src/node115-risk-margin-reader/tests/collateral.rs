// SPDX-License-Identifier: MIT
use node115_risk_margin_reader::read_table;
use node115_risk_margin_table_serde::MarginTable;
use rmp_serde::decode::{Deserializer, Error};

fn decode(bytes: &[u8]) -> Result<MarginTable, Error> {
    read_table(&mut Deserializer::from_read_ref(bytes))
}

#[test]
fn named_collateral_key_requires_all_sixteen_bytes() {
    // #115 0x4b7a502 compares the whole key, then tests the mask against 0xffff.
    let mut input = b"\x83\xabdescription\xa0\xacmargin_tiers\x90\xb0collateral_token\xcf".to_vec();
    let marker = input.len() - 1;
    input.extend(u64::MAX.to_be_bytes());
    assert_eq!(decode(&input).unwrap().collateral_token, u64::MAX);
    for i in marker - 16..marker {
        input[i] ^= 1;
        assert_eq!(decode(&input).unwrap().collateral_token, 0);
        input[i] ^= 1;
    }
    input.pop();
    assert!(decode(&input).is_err());
}
