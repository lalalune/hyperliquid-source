use super::*;
use action_dispatch::{account_windows::Limits, accounts::AccountState, set_referrer::Moment};
use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
use node115_staking::JailingTime;

fn setup() -> (AccountState, HandlerContext) {
    let mut accounts = AccountState::default();
    accounts.staking.native_token_exists = true;
    accounts.rewards.spot.tokens = ["USDC", "HYPE"]
        .into_iter()
        .map(|name| SpotTokenSpec {
            name: name.into(),
            sz_decimals: 1,
            wei_decimals: 3,
        })
        .collect();
    accounts.rewards.spot.user_states.insert(
        USER,
        BTreeMap::from([(
            1,
            SpotBalance {
                total: 1_000,
                hold: 200,
                entry_ntl: 3_333,
            },
        )]),
    );
    accounts.rewards.valuation_prices.insert(1, 123);
    let ctx = HandlerContext {
        now: Moment::new(719_163, 1, 5),
        transfer_classes: BTreeMap::from([(USER, 2)]),
        ..Default::default()
    };
    (accounts, ctx)
}

fn deposit(
    accounts: &mut AccountState,
    ctx: &HandlerContext,
    index: usize,
    amount: u64,
) -> Result<HandlerResult<HandlerArgs<'static>>, DispatchError> {
    let mut raw = bytes(index);
    raw[8..].fill(0xcc);
    put(&mut raw, if index == 62 { 40 } else { 8 }, amount);
    Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &SelectorState {
            deposit_token: Some(1),
            ..Default::default()
        },
        state: &mut state(),
        accounts,
    }
    .handle(ActionView::inline(&raw), USER, ctx, unexpected, |call| {
        assert_eq!((call.original, call.effective), (USER, ALIAS));
        let HandlerArgs::PrepareStakeDeposit {
            class,
            token,
            amount,
        } = call.arguments
        else {
            panic!("unexpected deposit continuation")
        };
        HandlerArgs::PrepareStakeDeposit {
            class,
            token,
            amount,
        }
    })
}

fn balance(accounts: &mut AccountState) -> &mut SpotBalance {
    accounts
        .rewards
        .spot
        .user_states
        .get_mut(&USER)
        .unwrap()
        .get_mut(&1)
        .unwrap()
}

#[test]
fn both_forms_credit_the_original_and_preserve_the_existing_hold() {
    for index in [62, 91] {
        let (mut accounts, ctx) = setup();
        accounts.staking.user_balances.insert(USER, 13);
        accounts.staking.user_balances.insert(ALIAS, 1);
        assert_eq!(
            deposit(&mut accounts, &ctx, index, 800),
            Ok(HandlerResult::Success)
        );
        assert_eq!(
            accounts.staking.user_balances,
            BTreeMap::from([(USER, 813), (ALIAS, 1)])
        );
        assert_eq!(
            *balance(&mut accounts),
            SpotBalance {
                total: 200,
                hold: 200,
                entry_ntl: 666
            }
        );
        assert!(accounts.rewards.credited_tokens.is_empty());
        assert_eq!(accounts.rewards.spot.user_states.len(), 1);
        assert_eq!(deposit(&mut accounts, &ctx, index, 1), Err(Rejected(0x2d)));
        assert_eq!(accounts.staking.user_balances[&USER], 813);
        assert!(accounts.windows.users.is_empty());
        assert_eq!(accounts.outcomes.split_count, 0);
    }
}

#[test]
fn availability_and_amount_checks_precede_stake_insertion() {
    let (mut accounts, ctx) = setup();
    accounts.outcomes.split_count = u64::MAX;
    for (amount, error) in [
        (LIMIT, Overflow(LIMIT)),
        (0, Rejected(0x30)),
        (801, Rejected(0x2d)),
        (LIMIT - 1, Rejected(0x2d)),
    ] {
        assert_eq!(deposit(&mut accounts, &ctx, 62, amount), Err(error));
        assert_eq!(accounts.outcomes.split_count, u64::MAX - 1);
    }
    let row = balance(&mut accounts);
    row.hold = u64::MAX;
    row.total = u64::MAX;
    assert_eq!(deposit(&mut accounts, &ctx, 91, 1), Err(Rejected(0x2d)));
    accounts.rewards.spot.user_states.clear();
    assert_eq!(deposit(&mut accounts, &ctx, 91, 1), Err(Rejected(0x2d)));
    assert!(accounts.rewards.spot.user_states.is_empty());
    assert!(accounts.staking.user_balances.is_empty());
}

#[test]
fn lock_equality_clears_before_the_checked_liquid_credit() {
    let (mut accounts, mut ctx) = setup();
    let deadline = JailingTime::new(719_163, 1, 6);
    accounts.staking_locks.insert(USER, deadline);
    accounts.staking.user_balances.insert(USER, u64::MAX - 4);
    let before = *balance(&mut accounts);
    assert_eq!(deposit(&mut accounts, &ctx, 91, 801), Err(Rejected(0x2d)));
    assert_eq!(deposit(&mut accounts, &ctx, 91, 5), Err(Rejected(0x141)));
    assert_eq!(accounts.staking_locks[&USER], deadline);
    ctx.now = Moment::new(719_163, 1, 6);
    assert_eq!(deposit(&mut accounts, &ctx, 91, 5), Err(Rejected(0xc3)));
    assert!(accounts.staking_locks.is_empty());
    assert_eq!(accounts.staking.user_balances[&USER], u64::MAX - 4);
    assert_eq!(*balance(&mut accounts), before);
    assert_eq!(
        deposit(&mut accounts, &ctx, 62, 4),
        Ok(HandlerResult::Success)
    );
    assert_eq!(accounts.staking.user_balances[&USER], u64::MAX);
}

#[test]
fn token_length_is_checked_only_after_the_stake_write() {
    let (mut accounts, ctx) = setup();
    let before = *balance(&mut accounts);
    accounts.rewards.spot.tokens.truncate(1);
    assert_eq!(deposit(&mut accounts, &ctx, 91, 30), Err(Rejected(0x2d)));
    assert_eq!(accounts.staking.user_balances[&USER], 30);
    assert_eq!(*balance(&mut accounts), before);
}

#[test]
fn reprice_the_remaining_quantity_only_when_needed() {
    const CUTOFF: u64 = 0x028f_5c28_f5c2_8f5c;
    for (old, price, expected) in [
        (0, 123, 246),
        (0, u64::MAX, 0),
        (CUTOFF, 123, CUTOFF),
        (CUTOFF - 1, 123, (((CUTOFF - 1) as f64) * 0.2) as u64),
        (123, 0, 123),
    ] {
        let (mut accounts, ctx) = setup();
        balance(&mut accounts).entry_ntl = old;
        accounts.rewards.valuation_prices.insert(1, price);
        accounts.rewards.entry_prices.insert(1, 999);
        assert_eq!(
            deposit(&mut accounts, &ctx, 62, 800),
            Ok(HandlerResult::Success)
        );
        assert_eq!(balance(&mut accounts).entry_ntl, expected);
    }
    for wei_decimals in [0, 21] {
        let (mut accounts, ctx) = setup();
        balance(&mut accounts).entry_ntl = 0;
        accounts.rewards.spot.tokens[1].wei_decimals = wei_decimals;
        assert_eq!(
            deposit(&mut accounts, &ctx, 62, 800),
            Err(InvalidReference(0x49))
        );
        assert_eq!(accounts.staking.user_balances[&USER], 800);
        assert_eq!(balance(&mut accounts).total, 1000);
    }
}

#[test]
fn account_window_precedes_limits_and_the_inner_token_is_reread() {
    let (mut accounts, mut ctx) = setup();
    ctx.transfer_classes.clear();
    assert_eq!(
        deposit(&mut accounts, &ctx, 91, 0),
        Err(InvalidReference(0x3c))
    );
    ctx.transfer_classes.insert(USER, 3);
    ctx.account_limits = Some(Limits {
        periods_ms: [1_000, 2_000],
        maxima: [1, 1],
    });
    assert_eq!(
        deposit(&mut accounts, &ctx, 91, LIMIT),
        Ok(HandlerResult::Forwarded(HandlerArgs::PrepareStakeDeposit {
            class: 3,
            token: 1,
            amount: LIMIT
        }))
    );
    assert_eq!(deposit(&mut accounts, &ctx, 62, 0), Err(Rejected(0x186)));
    assert_eq!(
        accounts.windows.users[&USER].windows.map(|w| w.count),
        [2, 2]
    );
    assert_eq!(accounts.windows.accepted, 1);
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::new()),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut accounts,
    };
    assert_eq!(
        gate.after_stake_preparation(USER, LIMIT, &ctx),
        Err(Overflow(LIMIT))
    );
    assert_eq!(
        gate.after_stake_preparation(USER, 0, &ctx),
        Err(Rejected(0x10a))
    );
    ctx.flag_7b9 = true;
    assert_eq!(
        deposit(&mut accounts, &ctx, 62, 800),
        Ok(HandlerResult::Success)
    );
    assert_eq!(accounts.windows.accepted, 1);
}
