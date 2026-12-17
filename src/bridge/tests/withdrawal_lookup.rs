use bridge::state::{lookup_fresh_withdrawal, WithdrawalLookupError};
use bridge::{
    apply_bridge_request_mutation, BridgeRequestKey, WithdrawalMutationRequest,
    WithdrawalMutationState, WithdrawalMutationStop,
};

fn lookup_image() -> [u8; 112] {
    let mut image = std::array::from_fn(|i| 255 - i as u8);
    image[..2].copy_from_slice(&[0xa2, 1]);
    image
}

#[test]
fn fresh_request_requires_both_keys_but_preserves_independent_prefix() {
    let mut input = std::array::from_fn(|i| i as u8);
    input[47] = 3;
    let key = BridgeRequestKey {
        word: 0x2726_2524_2322_2120,
        address: std::array::from_fn(|i| 48 + i as u8),
    };
    let mut state = WithdrawalMutationState {
        aggregate: u64::MAX,
        requests: Default::default(),
    };
    let request = WithdrawalMutationRequest {
        amount: 0x032e_2d2c_2b2a_2928,
        recipient: std::array::from_fn(|i| 68 + i as u8),
    };
    assert_eq!(
        apply_bridge_request_mutation(&mut state, key.clone(), request),
        WithdrawalMutationStop::AfterAggregateStore
    );
    let before = state.clone();
    let hit = lookup_fresh_withdrawal(&state, &input, lookup_image).unwrap();
    assert_eq!(hit.key, key);
    assert_eq!(hit.prefix, std::array::from_fn(|i| i as u8));
    assert_eq!(hit.tagged_lookup[0], 1);
    assert_eq!(hit.tagged_lookup[1..], lookup_image()[2..34]);
    for i in 0..88 {
        let mut changed = input;
        changed[i] ^= 1;
        let result = lookup_fresh_withdrawal(&state, &changed, lookup_image);
        if i < 32 {
            let forwarded = result.unwrap();
            assert_eq!(forwarded.prefix, changed[..32]);
            assert_eq!(forwarded.key, key);
        } else {
            assert_eq!(result, Err(WithdrawalLookupError::MissingRequest));
            assert_eq!(result.unwrap_err().result_word(), 0x94);
        }
    }
    assert_eq!(state, before);
}

#[test]
fn earlier_errors_win_over_empty_map() {
    let state = WithdrawalMutationState {
        aggregate: 0,
        requests: Default::default(),
    };
    for (input, expected) in [([255; 88], 0x154), ([0; 88], 0x9b)] {
        let err = lookup_fresh_withdrawal(&state, &input, || {
            let mut image = [0; 112];
            image[0] = 0x9b;
            image
        })
        .unwrap_err();
        assert_eq!(err.result_word(), expected);
    }
}
