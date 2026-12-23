use bridge::finalized_withdrawal::*;
use bridge::state::FinishedWithdrawals;
use bridge::WithdrawalMutationState;
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};

const ACTIVE: u64 = (1 << 63) + 7;

fn compare(seed: u8, epoch: Option<u64>, flip: Option<usize>) {
    let mut history = SnapshotStore::new(ACTIVE);
    if let Some(epoch) = epoch {
        let entries = flip
            .into_iter()
            .map(|index| ValidatorEntry {
                key: std::array::from_fn(|i| i as u8),
                signer: std::array::from_fn(|i| u8::from(i == index)),
                hot_address: [0xa5; 20],
                stake: 1,
            })
            .collect();
        history.insert_snapshot(EpochSnapshot { epoch, entries });
    }
    let mut state = FreshWithdrawalState {
        pending: WithdrawalMutationState {
            aggregate: 0,
            requests: Default::default(),
        },
        tracker: Default::default(),
        finished: FinishedWithdrawals::with_capacity(0),
    };
    let view = ExchangeView {
        time: [0xa5; 12],
        perp_dex_withdraw_fees: &[],
    };
    let helper =
        withdrawal_signer_image(&history, &[0; 20], std::array::from_fn(|i| seed ^ i as u8));
    let result = state.finalize(&[0; 88], &view, || helper, &history, &mut DiscardLedger);
    let mut out = [0xa5; 112];
    write_finalization_result(&result, [0x33; 112], &mut out);
    assert_eq!(
        result.unwrap_err().result_word(),
        if epoch != Some(ACTIVE) {
            155
        } else if flip == Some(20) {
            148
        } else {
            43
        }
    );
    assert!(state.tracker.entries.is_empty());
    assert_eq!(state.finished.entries().count(), 0);
    println!("image {:02x?}", [helper, out].concat());
}

#[test]
fn epoch_return() {
    for seed in [128, 64] {
        for key in [None, Some(7), Some(ACTIVE), Some(ACTIVE + 1)] {
            compare(seed, key, None);
        }
    }
    for i in 0..=20 {
        compare(128, Some(ACTIVE), Some(i));
    }
}
