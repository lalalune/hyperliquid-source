use super::*;
use crate::{
    account_windows::Limits,
    aliases::{AliasRow, AliasTable, Overrides},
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
    assert_eq!(check_legs(None, None), 1536);
}

#[test]
fn both_class_transfers_settle_the_interpreted_dex_zero_rows() {
    for arm in [51, 59] {
        for enabled in [None, Some(false), Some(true)] {
            assert_eq!(check_legs(Some(arm), enabled), 712);
        }
    }
}

#[test]
fn a_key_only_vault_cannot_silently_bypass_the_permission_byte() {
    with_state(|gate, book| {
        let overrides = BTreeMap::from([(USER, [2; 20])]);
        let mut gate = Admission {
            overrides: Overrides::Tree(&overrides),
            aliases: AliasTable {
                rows: &[],
                buckets: &[],
                controls: &[],
                seeds: [0; 2],
            },
            restricted: gate.restricted,
            selector: gate.selector,
            state: gate.state,
            accounts: gate.accounts,
        };
        for (token, error) in [(0, InvalidReference(0xb7)), (1, Rejected(0x15))] {
            book.dexes[0].token = token;
            assert_eq!(
                book.transfer(&mut gate, USER, 0, Direction::FromSpot, 0),
                Err(error)
            );
        }
        assert!(book.touched.is_empty());
        assert!(gate.state.secondary_value.is_empty());
    });
}

fn class_leg(
    gate: &mut Admission<'_>,
    book: &mut Ledgers<'_>,
    user: Address,
    arm: u64,
    to_spot: u8,
    amount: u64,
) -> Result<(), DispatchError> {
    let mut raw = [0; 80];
    raw[..8].copy_from_slice(&(0x86 + arm).to_le_bytes());
    // Keep the admission key distinct so only settlement can insert the
    // balance owner. Exercise an explicit child in the user path.
    let effective = [0x77; 20];
    let vault = gate.accounts.vaults.rows.contains_key(&user);
    let mut text = format!("{}.{:06}", amount / 1_000_000, amount % 1_000_000);
    let caller = if arm == 51 && !vault {
        use std::fmt::Write;
        text.push_str(" subaccount:0x");
        for byte in user {
            write!(text, "{byte:02x}").unwrap();
        }
        effective
    } else {
        user
    };
    if arm == 51 {
        raw[0x18..0x20].copy_from_slice(&(text.len() as u64).to_le_bytes());
        raw[0x48] = 1 - to_spot;
    } else {
        raw[8..16].copy_from_slice(&amount.to_le_bytes());
        raw[16] = 1 - to_spot;
    }
    let aliases = [AliasRow {
        hash: 0,
        key: user,
        target: effective,
    }];
    let overrides = if vault {
        BTreeMap::from([(user, effective)])
    } else {
        BTreeMap::new()
    };
    let mut gate = Admission {
        overrides: Overrides::Tree(&overrides),
        aliases: AliasTable {
            rows: if vault { &[] } else { &aliases },
            buckets: &[],
            controls: &[],
            seeds: [0; 2],
        },
        restricted: gate.restricted,
        selector: gate.selector,
        state: gate.state,
        accounts: gate.accounts,
    };
    gate.state.dexes.push(DexState::default());
    gate.state.users.insert(effective, None);
    let ctx = HandlerContext {
        transfer_classes: BTreeMap::from([(user, 1)]),
        ..Default::default()
    };
    let strings = [(8, text.as_bytes())];
    let result = gate
        .handle(
            ActionView {
                strings: &strings,
                ..ActionView::inline(&raw)
            },
            caller,
            &ctx,
            |_, _| panic!("unexpected lookup"),
            |call| call,
        )
        .unwrap();
    let HandlerResult::Forwarded(call) = result else {
        panic!("missing DEX handoff");
    };
    let result = gate.resume_account::<(), _>(call, &ctx, book, |_, _, _| panic!())?;
    assert_eq!(result, HandlerResult::Success);
    Ok(())
}

fn check_legs(arm: Option<u64>, enabled: Option<bool>) -> usize {
    let mut checked = 0;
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
        if arm.is_some()
            && (num(1) != 0 || num(3) >= crate::admission::TIMED_ROUTER_MAX_CWITHDRAW_WORD)
        {
            continue;
        }
        checked += 1;
        with_state(|gate, book| {
            let dex = num(1) as usize;
            let token = num(2) as usize;
            let user = if num(6) == 0 {
                USER
            } else {
                PROTECTED_VAULT_SET_B[0]
            };
            if let Some(allow) = enabled {
                let vault = gate.accounts.vaults.rows.entry(user).or_default();
                vault.borrow_lend_enabled = allow;
            }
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
            let result = match arm {
                Some(index) => class_leg(gate, book, user, index, num(0) as u8, num(3)),
                None => book.transfer(gate, user, dex, direction, num(3)),
            };
            let blocked = enabled.is_some_and(|allow| !allow || token != 0);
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
            let expected = if blocked {
                assert!(book.touched.is_empty());
                assert!(spot.credited_tokens.is_empty());
                (
                    "21",
                    signed(4),
                    signed(7),
                    num(8),
                    num(9),
                    num(10),
                    signed(14),
                    "-",
                )
            } else {
                (
                    input[15],
                    signed(16),
                    signed(17),
                    num(18),
                    num(19),
                    num(20),
                    signed(21),
                    input[22],
                )
            };
            let events = events.join(",");
            assert_eq!(
                (
                    code.as_str(),
                    context.accounts[&user].base,
                    aggregate,
                    row.total,
                    row.hold,
                    row.entry_ntl,
                    gate.state.secondary_value[&user],
                    events.as_str()
                ),
                expected,
                "case {i}, {line}"
            );
        });
    }
    checked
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

#[test]
fn class_transfer_changes_both_ledgers_without_sweeping_and_propagates_rejections() {
    with_state(|gate, book| {
        let ctx = HandlerContext {
            transfer_classes: BTreeMap::from([(USER, 0)]),
            ..Default::default()
        };
        gate.state.dexes.push(DexState::default());
        gate.state.users.insert(USER, None);
        gate.accounts.weight_ledger = Some(ledger(USER, 19, 0));
        gate.accounts.vaults.price = Some(10_000.);
        gate.accounts.rewards.spot.tokens = specs(1);
        let transfer = |gate: &mut Admission<'_>,
                        book: &mut Ledgers<'_>,
                        amount: u64,
                        perp: bool| {
            let mut bytes = [0u8; 24];
            bytes[0] = 0xc1;
            bytes[8..16].copy_from_slice(&amount.to_le_bytes());
            bytes[16] = u8::from(perp);
            let HandlerResult::Forwarded(call) = gate.handle(
                ActionView::inline(&bytes),
                USER,
                &ctx,
                |_, _| unreachable!(),
                |call| call,
            )?
            else {
                panic!("class action")
            };
            match gate.resume_account(call, &ctx, book, |_, _, _| -> Result<(), DispatchError> {
                unreachable!()
            })? {
                HandlerResult::Success => Ok(()),
                _ => panic!("class result"),
            }
        };
        assert_eq!(transfer(gate, book, 20, false), Err(Rejected(0x34)));
        assert_eq!(transfer(gate, book, 1, true), Err(Rejected(0x106)));
        assert_eq!(transfer(gate, book, 0, true), Ok(()));
        assert!(book.touched.is_empty());
        gate.accounts.vaults.rows.insert(USER, Default::default());
        assert_eq!(transfer(gate, book, 9, false), Err(Rejected(0x15)));
        gate.accounts
            .vaults
            .rows
            .get_mut(&USER)
            .unwrap()
            .borrow_lend_enabled = true;
        book.dexes[0].token = 1;
        assert_eq!(transfer(gate, book, 9, false), Err(Rejected(0x15)));
        book.dexes[0].token = 0;
        assert_eq!(transfer(gate, book, 9, false), Ok(()));
        assert_eq!(transfer(gate, book, 3, true), Ok(()));
        assert_eq!(
            gate.accounts.weight_ledger.as_ref().unwrap().accounts[&USER].base,
            13
        );
        assert_eq!(gate.accounts.vaults.aggregate, -6);
        assert_eq!(gate.state.secondary_value[&USER], -6);
        assert_eq!(gate.accounts.rewards.spot.user_states[&USER][&0].total, 600);
        assert_eq!(book.touched[&0], BTreeSet::from([USER]));
        book.dexes.clear();
        assert_eq!(transfer(gate, book, 0, true), Err(MissingDexRoot));
    });
}

#[test]
fn interpreted_class_transfers_match_live_root_and_spot_writes() {
    use crate::aliases::AliasRow;
    const CLIENT: Address = [0x11; 20];
    const SUB: Address = [0xab; 20];
    const ALIASES: [AliasRow; 1] = [AliasRow {
        hash: 0,
        key: SUB,
        target: CLIENT,
    }];
    let rows = include_str!(
        "../../../../../research/work-items/RE-010-node115-usd-class-transfers/balances.txt"
    );
    assert_eq!(rows.lines().count(), 168);
    for line in rows.lines() {
        let f: Vec<_> = line.split_ascii_whitespace().collect();
        assert_eq!(f.len(), 12);
        let n = |i: usize| f[i].parse::<u64>().unwrap();
        let signed = |i: usize| f[i].parse::<i64>().unwrap();
        let account = if n(0) == 1 { SUB } else { CLIENT };
        with_state(|gate, book| {
            gate.aliases.rows = &ALIASES;
            let ctx = HandlerContext {
                transfer_classes: BTreeMap::from([(account, 0)]),
                ..Default::default()
            };
            gate.state.dexes.push(DexState::default());
            gate.state.users.insert(CLIENT, None);
            gate.state.secondary_value.insert(account, 5);
            gate.accounts.weight_ledger = Some(ledger(account, signed(2), 2));
            gate.accounts.vaults.price = Some(10_000.);
            gate.accounts.vaults.aggregate = 8;
            let spot = &mut gate.accounts.rewards.spot;
            spot.tokens = specs(1);
            spot.user_states.entry(account).or_default().insert(
                0,
                SpotBalance {
                    total: 1800,
                    hold: 100,
                    entry_ntl: 800,
                },
            );
            let mut bytes = [0u8; 80];
            let amount = n(3);
            let mut text = format!("{}.{:06}", amount / 1_000_000, amount % 1_000_000);
            if account == SUB {
                text.push_str(" subaccount:abababababababababababababababababababab");
            }
            let strings: &[(usize, &[u8])] = if n(0) == 2 {
                bytes[0] = 0xc1;
                bytes[8..16].copy_from_slice(&amount.to_le_bytes());
                bytes[0x10] = n(1) as u8;
                &[]
            } else {
                bytes[0] = 0xb9;
                bytes[0x18..0x20].copy_from_slice(&(text.len() as u64).to_le_bytes());
                bytes[0x48] = n(1) as u8;
                &[(8, text.as_bytes())]
            };
            let call = gate
                .handle(
                    ActionView {
                        strings,
                        ..ActionView::inline(&bytes)
                    },
                    CLIENT,
                    &ctx,
                    |_, _| unreachable!(),
                    |call| call,
                )
                .unwrap();
            let HandlerResult::Forwarded(call) = call else {
                panic!("expected a transfer")
            };
            let code = match gate.resume_account(
                call,
                &ctx,
                book,
                |_, _, _| -> Result<(), DispatchError> { unreachable!() },
            ) {
                Ok(HandlerResult::Success) => 0x1a2,
                Err(Rejected(tag)) => tag,
                _ => panic!("{line}"),
            };
            let root = gate.accounts.weight_ledger.as_ref().unwrap();
            let row = gate.accounts.rewards.spot.user_states[&account][&0];
            assert_eq!(
                (
                    u64::from(code),
                    root.accounts[&account].base,
                    gate.accounts.vaults.aggregate,
                    row.total,
                    row.hold,
                    row.entry_ntl,
                    gate.state.secondary_value[&account]
                ),
                (n(4), signed(5), signed(6), n(7), n(8), n(9), signed(10)),
                "{line}"
            );
            assert_eq!(
                book.touched
                    .get(&0)
                    .is_some_and(|keys| keys.contains(&account)),
                f[11].contains("touch")
            );
            assert_eq!(
                gate.accounts
                    .rewards
                    .credited_tokens
                    .get(&account)
                    .is_some_and(|tokens| tokens.contains(&0)),
                f[11].contains("credit")
            );
            if account == SUB {
                assert_eq!(
                    gate.state.users.contains_key(&account),
                    f[11].contains("update")
                );
            }
            assert_eq!(gate.accounts.windows.moves, 0);
        })
    }
}

#[test]
fn restore_uses_binary64_reserve_before_deciding_to_credit_spot() {
    // At 0x447c489 both exact decimal products end in .99. Only the
    // larger one reaches the next integer before cvttsd2si at 0x447c4cf.
    for (reserve, base, moved) in [
        (99_999_999_999_999, 100_999_999_999_999, 1),
        (999_999_999_999_999, 1_009_999_999_999_999, 0),
        (999_999_999_999_999, 1_010_000_000_000_000, 1),
    ] {
        with_state(|gate, book| {
            gate.accounts.weight_ledger = Some(ledger(USER, base, reserve));
            gate.accounts.vaults.price = Some(10_000.);
            gate.accounts.rewards.spot.tokens = specs(1);
            let route = crate::account_preparation::Route {
                user: USER,
                token: 0,
                class_four: false,
                in_overrides: false,
            };
            route.restore_token(gate, book, 0, Some(0)).unwrap();

            let root = gate.accounts.weight_ledger.as_ref().unwrap();
            assert_eq!(root.accounts[&USER].base, base - moved);
            assert_eq!(gate.accounts.vaults.aggregate, -moved);
            let spot = &gate.accounts.rewards.spot.user_states;
            if moved == 0 {
                assert!(!spot.contains_key(&USER));
                assert!(book.touched.is_empty());
            } else {
                assert_eq!(spot[&USER][&0].total, 100);
            }
        });
    }
}
