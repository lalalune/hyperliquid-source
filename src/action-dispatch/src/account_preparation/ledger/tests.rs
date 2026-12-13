use super::*;
use crate::{
    account_windows::Limits,
    aliases::{AliasTable, Overrides},
    checks::{DexState, TradingState},
    selection::{ActionView, HandlerContext, HandlerResult, SelectorState},
    set_referrer::Moment,
};
use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
use node115_quantity_source::{Account, Position};
use vaults::deposit::PROTECTED_VAULT_SET_B;

const USER: Address = [1; 20];

fn ledger(user: Address, base: i64, reserve: u64) -> Context {
    Context {
        accounts: BTreeMap::from([(
            user,
            Account {
                base,
                positions: vec![],
            },
        )]),
        reserves: BTreeMap::from([(user, reserve)]),
        oracles: vec![],
        cap: 4,
    }
}

fn with_state(test: impl FnOnce(&mut Admission<'_>, &mut Ledgers<'_>)) {
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::new()),
        aliases: AliasTable {
            rows: &[],
            buckets: &[],
            controls: &[],
            seeds: [0, 0],
        },
        restricted: &BTreeSet::new(),
        selector: &SelectorState {
            deposit_token: Some(0),
            ..Default::default()
        },
        state: &mut TradingState::default(),
        accounts: &mut AccountState::default(),
    };
    let mut book = Ledgers {
        dexes: vec![Dex { index: 0, token: 0 }, Dex { index: 1, token: 0 }],
        ..Default::default()
    };
    test(&mut gate, &mut book)
}

fn specs(count: u8) -> Vec<SpotTokenSpec> {
    (0..count)
        .map(|i| SpotTokenSpec {
            name: format!("t{i}"),
            sz_decimals: i,
            wei_decimals: 6 - i,
        })
        .collect()
}

#[test]
fn interpreted_legs_match_both_ledgers_and_secondary_counter() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../research/work-items/RE-010-node115-account-ledgers/legs.tsv"
    );
    let rows = std::fs::read_to_string(path).unwrap();
    assert_eq!(rows.lines().count(), 1536);
    for (i, line) in rows.lines().enumerate() {
        let input: Vec<_> = line.split_ascii_whitespace().collect();
        assert_eq!(input.len(), 23);
        let num = |n: usize| input[n].parse::<u64>().unwrap();
        let signed = |n: usize| input[n].parse::<i64>().unwrap();
        with_state(|gate, book| {
            let dex = num(1) as usize;
            let token = num(2) as usize;
            let user = if num(6) == 0 {
                USER
            } else {
                PROTECTED_VAULT_SET_B[0]
            };
            let context = ledger(user, signed(4), num(5));
            let price = f64::from_bits(num(13));
            book.dexes[dex].token = token;
            if dex == 0 {
                gate.accounts.weight_ledger = Some(context);
                gate.accounts.vaults.aggregate = signed(7);
                gate.accounts.vaults.price = Some(price);
            } else {
                book.other.insert(
                    dex,
                    NamedDex {
                        ledger: context,
                        aggregate: signed(7),
                        price,
                    },
                );
            }
            let spot = &mut gate.accounts.rewards;
            spot.spot.tokens = specs(num(12) as u8);
            if input[11] != "-1" {
                spot.entry_prices.insert(token, num(11));
            }
            spot.spot.user_states.entry(user).or_default().insert(
                token,
                SpotBalance {
                    total: num(8),
                    hold: num(9),
                    entry_ntl: num(10),
                },
            );
            gate.state.secondary_value.insert(user, signed(14));
            let direction = if num(0) == 1 {
                Direction::ToSpot
            } else {
                Direction::FromSpot
            };
            let result = book.transfer(gate, user, dex, direction, num(3));
            let code = match result {
                Ok(()) => 0x1a2u16.to_string(),
                Err(Rejected(code)) => code.to_string(),
                Err(InvalidReference(0x4e0)) => "abs".to_string(),
                Err(error) => panic!("case {i} failed with {error:?}"),
            };
            let (context, aggregate) = if dex == 0 {
                (
                    gate.accounts.weight_ledger.as_ref().unwrap(),
                    gate.accounts.vaults.aggregate,
                )
            } else {
                (&book.other[&dex].ledger, book.other[&dex].aggregate)
            };
            let spot = &gate.accounts.rewards;
            let row = spot.spot.user_states[&user][&token];
            let mut events = vec![];
            if book
                .touched
                .get(&dex)
                .is_some_and(|keys| keys.contains(&user))
            {
                events.push("touch");
            }
            if spot
                .credited_tokens
                .get(&user)
                .is_some_and(|keys| keys.contains(&token))
            {
                events.push("credit");
            }
            if gate.state.users.contains_key(&user) {
                events.push("update");
            }
            if events.is_empty() {
                events.push("-");
            }
            assert!(gate.state.user_value.is_empty());
            assert_eq!(
                gate.accounts.vaults.other_dex_users.contains(&user),
                dex == 1 && input[22] != "-"
            );
            assert_eq!(
                (
                    code.as_str(),
                    context.accounts[&user].base,
                    aggregate,
                    row.total,
                    row.hold,
                    row.entry_ntl,
                    gate.state.secondary_value[&user],
                    events.join(",")
                ),
                (
                    input[15],
                    signed(16),
                    signed(17),
                    num(18),
                    num(19),
                    num(20),
                    signed(21),
                    input[22].to_string()
                ),
                "case {i}, {line}"
            );
        });
    }
}

#[test]
fn sweep_reads_live_positions_and_funds_named_deficit_before_staking() {
    with_state(|gate, book| {
        let ctx = HandlerContext {
            now: Moment::new(719_163, 0, 0),
            account_limits: Some(Limits {
                periods_ms: [1000, 2000],
                maxima: [1, 1],
            }),
            transfer_classes: BTreeMap::from([(USER, 3)]),
            token_decimals: BTreeMap::from([(0, 5)]),
            ..Default::default()
        };
        gate.state.dexes.push(DexState::default());
        gate.state.spot.frozen = vec![None];
        gate.state.users.insert(USER, None);
        let mut root = ledger(USER, 120, 100);
        root.oracles = vec![5];
        root.accounts
            .get_mut(&USER)
            .unwrap()
            .positions
            .push(Position {
                key: 10_000,
                tag: 0,
                divisor: 10,
                size: 6,
            });
        gate.accounts.weight_ledger = Some(root);
        gate.accounts.vaults.price = Some(10_000.);
        gate.accounts.staking.native_token_exists = true;
        gate.accounts.rewards.spot.tokens = specs(1);
        book.other.insert(
            1,
            NamedDex {
                ledger: ledger(USER, -8, 0),
                aggregate: 10,
                price: 20_000.,
            },
        );
        book.caps.insert(1, 15);
        let mut bytes = [0; 160];
        bytes[0] = 0x86 + 91;
        bytes[8] = 70;
        let HandlerResult::Forwarded(call) = gate
            .handle(
                ActionView::inline(&bytes),
                USER,
                &ctx,
                |_, _| unreachable!(),
                |call| call,
            )
            .unwrap()
        else {
            panic!("preparation missing")
        };
        assert_eq!(
            gate.resume_account(call, &ctx, book, |_, _, _| unreachable!()),
            Ok(HandlerResult::<()>::Success)
        );
        // 120+30-7-101=42 leaves DEX 0. Of that, 5 funds a shortfall
        // of 8 on DEX 1. The deposit consumes another 70 spot units.
        assert_eq!(
            gate.accounts.weight_ledger.as_ref().unwrap().accounts[&USER].base,
            78
        );
        assert_eq!(gate.accounts.vaults.aggregate, -42);
        assert_eq!(book.other[&1].ledger.accounts[&USER].base, -3);
        assert_eq!(book.other[&1].aggregate, 15);
        assert_eq!(
            gate.accounts.rewards.spot.user_states[&USER][&0].total,
            3630
        );
        assert_eq!(gate.accounts.staking.user_balances[&USER], 70);
        assert_eq!(gate.state.secondary_value[&USER], -32);
    });
}

#[test]
fn invalid_entry_scale_stops_after_the_credit_and_before_the_counter() {
    with_state(|gate, book| {
        gate.accounts.weight_ledger = Some(ledger(USER, 100, 0));
        gate.accounts.vaults.price = Some(1.);
        book.dexes[0].token = 1;
        gate.accounts.rewards.entry_prices.insert(1, 42);
        gate.accounts.rewards.spot.tokens = specs(2);
        gate.accounts.rewards.spot.tokens[1].wei_decimals = 0;
        assert_eq!(
            book.transfer(gate, USER, 0, Direction::ToSpot, 10),
            Err(InvalidReference(0x49))
        );
        assert_eq!(gate.accounts.vaults.aggregate, -10);
        assert_eq!(
            gate.accounts.rewards.spot.user_states[&USER][&1].total,
            1000
        );
        assert!(gate.state.secondary_value.is_empty());
    });
}

#[test]
fn placement_moves_root_collateral_and_restores_after_a_market_error() {
    use crate::account_preparation::OrderLocation;

    for enabled_after in [true, false] {
        with_state(|gate, book| {
            let ctx = HandlerContext {
                transfer_classes: [(USER, 2)].into(),
                ..Default::default()
            };
            gate.accounts.weight_ledger = Some(ledger(USER, 120, 0));
            gate.accounts.vaults.price = Some(10_000.);
            gate.accounts.rewards.spot.tokens = specs(1);
            book.other.insert(
                1,
                NamedDex {
                    ledger: ledger(USER, 0, 0),
                    aggregate: 10,
                    price: 20_000.,
                },
            );
            book.caps.insert(1, 15);
            gate.accounts.outcomes.split_count = u64::MAX;
            let saved = gate
                .with_order_account(
                    USER,
                    &ctx,
                    book,
                    OrderLocation::Perpetual(1),
                    true,
                    |gate, book| {
                        assert_eq!(gate.accounts.outcomes.split_count, u64::MAX);
                        assert_eq!(
                            gate.accounts.weight_ledger.as_ref().unwrap().accounts[&USER].base,
                            115
                        );
                        assert_eq!(gate.accounts.vaults.aggregate, -5);
                        assert_eq!(book.other[&1].ledger.accounts[&USER].base, 5);
                        assert_eq!(book.other[&1].aggregate, 15);
                        assert_eq!(gate.accounts.windows.moves, 1);
                        assert_eq!(gate.state.secondary_value[&USER], 5);
                        (Err::<(), _>(0xc8), enabled_after)
                    },
                )
                .unwrap();
            assert_eq!(saved, Err(0xc8));
            assert_eq!(gate.accounts.outcomes.split_count, u64::MAX - 1);
            let left = if enabled_after { 0 } else { 5 };
            assert_eq!(gate.accounts.vaults.aggregate, -left);
            assert_eq!(book.other[&1].aggregate, 10 + left);
            assert_eq!(
                gate.accounts.weight_ledger.as_ref().unwrap().accounts[&USER].base,
                120 - left
            );
            assert_eq!(book.other[&1].ledger.accounts[&USER].base, left);
            assert_eq!(gate.accounts.rewards.spot.user_states[&USER][&0].total, 0);
            assert_eq!(gate.accounts.windows.moves, 1 + u64::from(enabled_after));
            assert_eq!(gate.accounts.windows.accepted, 0);
            assert_eq!(gate.state.secondary_value[&USER], left);
        });
    }
}
