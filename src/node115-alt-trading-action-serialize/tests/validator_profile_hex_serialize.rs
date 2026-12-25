use std::collections::BTreeSet;

use node115_alt_trading_action_serialize::types::{
    Address, Epoch, H160, ValidatorProfile, ValidatorSet,
};

#[test]
fn validator_profile_serializes_addresses_as_prefixed_lowercase_hex() {
    let profile = ValidatorProfile {
        power: 100,
        validator: Address(H160([0x01; 20])),
        signer: Address(H160([0xab; 20])),
    };
    let expected = "100-0x0101010101010101010101010101010101010101-0xabababababababababababababababababababab";

    let encoded = serde_json::to_value(&profile).unwrap();
    assert_eq!(encoded, serde_json::Value::String(expected.to_owned()));

    let mut profiles = BTreeSet::new();
    profiles.insert(profile);
    let set = ValidatorSet {
        profiles,
        epoch: Epoch(7),
    };
    let set_json = serde_json::to_value(&set).unwrap();
    assert_eq!(set_json["profiles"][0], expected);
    assert_eq!(set_json["epoch"], 7);
}

#[test]
fn validator_profile_keeps_leading_zero_digits_of_each_address() {
    // #115 writes each address at full width (alternate lower hex, two digits per byte).
    let mut low = [0u8; 20];
    low[19] = 0x01;
    let profile = ValidatorProfile {
        power: 0,
        validator: Address(H160(low)),
        signer: Address(H160([0x0f; 20])),
    };
    assert_eq!(
        serde_json::to_value(&profile).unwrap(),
        serde_json::Value::String(
            "0-0x0000000000000000000000000000000000000001-0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f".to_owned()
        )
    );
}
