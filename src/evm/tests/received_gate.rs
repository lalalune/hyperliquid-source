//! #115 caller 0x421023b filters the decoded word before native conversion.
use evm::deposit_logs::{decode_received, RECEIVED_TOPIC};
use evm::journal::Log;
use evm::{extract_l1_effects, L1Effect, HYPE_SYSTEM_ADDRESS};

fn received(data: Vec<u8>) -> Log {
    Log {
        address: HYPE_SYSTEM_ADDRESS,
        topics: vec![RECEIVED_TOPIC, [0xa1; 32]],
        data,
    }
}

#[test]
fn zero_is_decodable_but_never_a_native_effect() {
    let mut log = received(vec![0; 32]);
    for trailing in [false, true] {
        if trailing {
            log.data.push(1);
        }
        let event = decode_received(&log.topics, &log.data).unwrap();
        assert_eq!(event.amount, [0; 32]);
        assert!(extract_l1_effects(9, &[log.clone()], &|_, _| false).is_empty());
    }
}

#[test]
fn every_amount_bit_survives_the_zero_gate() {
    for bit in 0..256 {
        let mut amount = [0; 32];
        amount[bit / 8] = 1 << (bit % 8);
        let logs = [
            received(vec![0; 32]),
            received(amount.to_vec()),
            received(vec![0; 31]),
        ];
        assert_eq!(
            extract_l1_effects(9, &logs, &|_, _| false),
            [L1Effect::HypeReceived {
                tx_index: 9,
                user: [0xa1; 20],
                amount
            }],
            "bit {bit}"
        );
    }
}
