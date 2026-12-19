//! #115 caller 0x421023b filters the decoded word before native conversion.
use evm::block_log_scan::ExecutionStatus;
use evm::deposit_filter::{scale, DepositRecord, HYPE_EXPONENT};
use evm::deposit_logs::{decode_received, RECEIVED_TOPIC};
use evm::journal::Log;
use evm::{extract_l1_effects, L1Effect, L1EffectSink, HYPE_SYSTEM_ADDRESS};

struct Hype;

impl L1EffectSink for Hype {
    fn apply(&mut self, _: &L1Effect) {}
    fn hype_token(&self) -> Option<u64> {
        Some(150)
    }
}

fn received(data: Vec<u8>) -> Log {
    Log {
        address: HYPE_SYSTEM_ADDRESS,
        topics: vec![RECEIVED_TOPIC, [0xa1; 32]],
        data,
    }
}

fn deposits(logs: &[Log]) -> Vec<L1Effect> {
    let (deposits, actions) =
        extract_l1_effects(9, &[0x5a; 32], ExecutionStatus::Success, logs, &|_, _| false, &Hype);
    assert!(actions.is_empty());
    deposits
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
        assert!(deposits(&[log.clone()]).is_empty());
    }
}

#[test]
fn every_amount_bit_survives_the_zero_gate() {
    // A nonzero amount passes 0x421023b; the record then holds the amount scaled by 10^-10
    // (`0x434f910`), and an amount that does not scale below 0x0ccccccccccccccc records nothing.
    for bit in 0..256 {
        let mut amount = [0; 32];
        amount[bit / 8] = 1 << (bit % 8);
        let logs = [
            received(vec![0; 32]),
            received(amount.to_vec()),
            received(vec![0; 31]),
        ];
        let want: Vec<L1Effect> = scale(&amount, HYPE_EXPONENT)
            .map(|scaled| L1Effect::Deposit {
                tx_index: 9,
                record: DepositRecord { context: [0x5a; 32], token: 150, amount: scaled, user: [0xa1; 20] },
            })
            .into_iter()
            .collect();
        assert_eq!(deposits(&logs), want, "bit {bit}");
    }
}
