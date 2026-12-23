use bridge::finalized_withdrawal::*;
use bridge::raw_signature_tracker::VoteStep;
use bridge::state::FinishedWithdrawals;
use bridge::WithdrawalMutationState;
use node115_staking::SnapshotStore;

#[test]
fn action_returns() {
    let mut state = FreshWithdrawalState {
        pending: WithdrawalMutationState {
            aggregate: 0,
            requests: Default::default(),
        },
        tracker: Default::default(),
        finished: FinishedWithdrawals::with_capacity(0),
    };
    let view = ExchangeView {
        time: [0; 12],
        perp_dex_withdraw_fees: &[],
    };
    for seed in [0x80, 0x40] {
        for (amount, tag) in [
            (AMOUNT_LIMIT, 43u16),
            (u64::MAX, 155),
            (AMOUNT_LIMIT - 1, 418),
            (0, 43),
            (1, 155),
        ] {
            let mut input = [0; 88];
            input[40..48].copy_from_slice(&amount.to_le_bytes());
            let result = state.finalize(
                &input,
                &view,
                || {
                    assert!(amount < AMOUNT_LIMIT);
                    let mut helper = std::array::from_fn(|i| i as u8);
                    helper[..2].copy_from_slice(&tag.to_le_bytes());
                    helper
                },
                &SnapshotStore::new(0),
                &mut DiscardLedger,
            );
            assert!(result.is_err());
            let scratch = std::array::from_fn(|i| seed ^ i as u8);
            let mut output = [0xa5; 112];
            write_finalization_result(&result, scratch, &mut output);
            if amount >= AMOUNT_LIMIT {
                assert_eq!(&output[16..], &[0xa5; 96]);
            } else if tag == 418 {
                assert_eq!(&output[2..], &scratch[2..]);
            } else {
                assert_eq!(output[111], 111);
            }
            println!("image {output:02x?}");
        }
    }
    let mut out = [0xa5; 112];
    write_finalization_result(&Ok(VoteStep::Pending), [0; 112], &mut out);
    assert_eq!(&out[..2], &[0xa2, 1]);
    assert_eq!(&out[2..], &[0xa5; 110]);
    println!("image {out:02x?}");
}
