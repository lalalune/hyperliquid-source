use bridge::state::WithdrawalHandoff;
use bridge::BridgeRequestKey;

fn hit() -> WithdrawalHandoff {
    WithdrawalHandoff {
        key: BridgeRequestKey {
            word: 0x1234,
            address: [0xcd; 20],
        },
        prefix: [0x44; 32],
        tagged_lookup: [1; 33],
    }
}

#[test]
fn sentinel_returns_absent_without_touching_payload_or_calling_followups() {
    let mut helper = [0xff; 96];
    helper[..8].copy_from_slice(&[1, 0, 0, 0, 0, 0, 0, 128]);
    let mut out = [0x55; 112];
    hit().finish(&helper, |_| panic!("unexpected followup"), &mut out);
    assert_eq!(out[..3], [0xa2, 1, 0]);
    assert_eq!(out[3..], [0x55; 109]);
}

#[test]
fn every_single_bit_neighbor_forwards_key_and_last_two_lanes() {
    for bit in 0..64 {
        let mut helper = std::array::from_fn(|i| i as u8);
        helper[..8].copy_from_slice(&(0x8000_0000_0000_0001u64 ^ (1 << bit)).to_le_bytes());
        let mut out = [0x55; 112];
        let mut seen = None;
        hit().finish(&helper, |key| seen = Some(key.clone()), &mut out);
        assert_eq!(seen, Some(hit().key));
        assert_eq!(out[..3], [0xa2, 1, 1]);
        assert_eq!(out[3..35], (64..96).collect::<Vec<u8>>());
        assert_eq!(out[35..], [0x55; 77]);
    }
}
