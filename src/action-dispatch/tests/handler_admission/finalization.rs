use super::*;
use action_dispatch::withdrawal_signing::Withdrawal;
use bridge::BridgeRequestKey;
use node115_staking::{EpochSnapshot, ValidatorEntry};

fn dispatch(
    gate: &mut Admission<'_>,
    ctx: &HandlerContext,
    signer: Address,
    data: &[u8],
) -> Result<HandlerResult<()>, DispatchError> {
    gate.handle(ActionView::inline(data), signer, ctx, unexpected, |_| ())
}

#[test]
fn amount_precedes_epoch_lookup() {
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::new()),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &SelectorState::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let mut data = bytes(47);
    put(&mut data, 48, LIMIT);
    assert_eq!(
        dispatch(&mut gate, &HandlerContext::default(), USER, &data),
        Err(Overflow(LIMIT))
    );
}

#[test]
fn wrapper_results_and_shared_request_lifecycle() {
    let log=include_str!("../../../../research/work-items/RE-010-node115-withdrawal-signatures/finalization-dispatch/static.log");
    let mut count = 0;
    for line in log.lines().filter_map(|s| s.strip_prefix("case ")) {
        let mut fields = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [amount, status, tag, error, calls]: [u64; 5] =
            std::array::from_fn(|_| fields.next().unwrap());
        let mut gate = Admission {
            overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS), (OTHER, ALIAS)])),
            aliases: empty_table(),
            restricted: &BTreeSet::new(),
            selector: &SelectorState::default(),
            state: &mut state(),
            accounts: &mut Default::default(),
        };
        let mut ctx = HandlerContext {
            now: action_dispatch::set_referrer::Moment::new(719_163, 8, 99),
            ..Default::default()
        };
        if status != 0x9b {
            ctx.snapshots.insert_snapshot(EpochSnapshot {
                epoch: ctx.snapshots.active_epoch,
                entries: [(USER, 2), (OTHER, 1)]
                    .into_iter()
                    .map(|(signer, stake)| ValidatorEntry {
                        signer,
                        stake,
                        key: [signer[0]; 32],
                        hot_address: [7; 20],
                    })
                    .collect(),
            });
        }
        let key = BridgeRequestKey {
            word: 0x1122334455667788,
            address: [5; 20],
        };
        let request = Withdrawal {
            recipient: [6; 20],
            amount,
        };
        let mut data = bytes(47);
        data[8..40].fill(9);
        put(&mut data, 40, key.word);
        put(&mut data, 48, amount);
        data[56..76].copy_from_slice(&key.address);
        data[76..96].copy_from_slice(&request.recipient);
        gate.accounts
            .bridge_withdrawals
            .entry(key.clone())
            .or_default()
            .candidates
            .insert(request, Default::default());
        if status == 0x94 {
            data[95] ^= 1;
        }
        let signer = if status == 0x2b { ALIAS } else { USER };
        let expected = match (tag, error, calls) {
            (14, 0, 1) => Ok(HandlerResult::Success),
            (15, 0x154, 0) => Err(Overflow(amount)),
            (15, code, 1) => Err(Rejected(code as u16)),
            _ => panic!("{line}"),
        };
        assert_eq!(
            dispatch(&mut gate, &ctx, signer, &data[..96]),
            expected,
            "{line}"
        );
        count += 1;
        assert!(gate.accounts.bridge_withdrawals.contains_key(&key));
        assert!(gate.accounts.finished_withdrawals.is_empty());
        if tag == 15 {
            assert!(gate.accounts.finalization_votes.entries.is_empty());
            continue;
        }
        // Exactly two thirds remains pending, even on a duplicate.
        assert_eq!(
            dispatch(&mut gate, &ctx, USER, &data),
            Ok(HandlerResult::Success)
        );
        assert_eq!(
            gate.accounts.finalization_votes.entries[&key].votes[&[9; 32]],
            BTreeSet::from([[1; 32]])
        );
        for offset in [40, 55, 75, 95] {
            let mut wrong = data;
            wrong[offset] ^= 1;
            let expected = if offset == 55 && amount != 0 {
                Overflow(amount ^ (1 << 56))
            } else {
                Rejected(0x94)
            };
            assert_eq!(dispatch(&mut gate, &ctx, OTHER, &wrong), Err(expected));
        }
        let decision = if amount == 0 {
            gate.state.dexes.clear();
            Err(MissingDexRoot)
        } else {
            Ok(HandlerResult::Success)
        };
        assert_eq!(dispatch(&mut gate, &ctx, OTHER, &data), decision);
        assert!(gate.accounts.finalization_votes.entries.is_empty());
        assert!(gate.accounts.bridge_withdrawals.is_empty());
        assert_eq!(
            gate.accounts.finished_withdrawals[&key],
            [0x1a, 0x40, 0xf6, 0, 8, 0, 0, 0, 99, 0, 0, 0]
        );
        assert_eq!(dispatch(&mut gate, &ctx, USER, &data), Err(Rejected(0x94)));
    }
    assert_eq!(count, 16);
}
