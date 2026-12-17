use super::*;
use action_dispatch::{
    account_preparation::{
        borrow_lend::{Plan, Settings},
        Blp, Ledgers,
    },
    account_windows::Limits,
    accounts::AccountState,
    set_referrer::Moment,
};
use clearinghouse::spot_clearinghouse::SpotBalance;
use std::cell::Cell;

struct Reserves(BTreeMap<usize, u64>);

impl Blp for Reserves {
    fn tokens(&self) -> &BTreeMap<usize, u64> {
        &self.0
    }

    fn balances(&self, _: Address, _: usize) -> Option<[u64; 2]> {
        panic!("class four cannot wrap the operation")
    }

    fn adjust(&mut self, _: &mut AccountState, _: Address, _: usize, _: u8) {
        panic!("class four cannot wrap the operation")
    }
}

#[test]
fn bole_matches_both_interpreted_entry_forms_and_window_writes() {
    let rows = include_str!(
        "../../../../research/work-items/RE-010-node115-borrow-lend-dispatch/cases.tsv"
    );
    assert_eq!(rows.lines().count(), 2223);
    for line in rows.lines() {
        let f: Vec<_> = line.split('\t').collect();
        assert_eq!(f.len(), 37);
        let v = |i: usize| f[i].parse::<u64>().unwrap();
        let bit = |mask: u64| v(6) & mask != 0;
        let token = v(2) as usize;
        let mut raw = bytes(v(0) as usize);
        let text = format!("{:0width$}", v(4), width = if v(3) == 2 { 101 } else { 1 });
        if v(0) == 56 {
            put(&mut raw, 8, v(3));
            put(&mut raw, 16, v(4));
            put(&mut raw, 24, v(2));
            raw[32] = v(1) as u8;
        } else {
            put(
                &mut raw,
                8,
                if v(3) == 0 {
                    1 << 63
                } else {
                    text.len() as u64
                },
            );
            put(&mut raw, 24, text.len() as u64);
            put(&mut raw, 32, v(2));
            raw[40] = v(1) as u8;
        }
        let settings = Settings {
            limits: Limits {
                periods_ms: [2000, 5000],
                maxima: [v(7), v(8)],
            },
            block_borrow: bit(4),
            require_supply_liquidity: bit(8),
            enabled: bit(16),
            block_borrow_and_withdraw: bit(32),
        };
        let ctx = HandlerContext {
            borrow_lend: Some(settings),
            now: Moment::new(719_163, v(11) as u32, 0),
            transfer_classes: BTreeMap::from([(USER, v(5) as u8)]),
            account_limits: Some(Limits {
                periods_ms: [10000; 2],
                maxima: [v(14), 0],
            }),
            flag_7b8: bit(1),
            flag_7b9: bit(2),
            token_decimals: BTreeMap::from([(token, 0)]),
            ..Default::default()
        };
        let mut accounts = AccountState::default();
        if f[9] != "-1" {
            let mut window = accounts.borrow_lend.global;
            window.count = v(9);
            accounts.borrow_lend.users.insert(USER, window);
        }
        accounts.borrow_lend.global.count = v(10);
        accounts.outcomes.split_count = v(22);
        if v(13) != 0 {
            let vault = accounts.vaults.rows.entry(USER).or_default();
            vault.mode = u32::from(v(13) == 3);
            vault.borrow_lend_enabled = v(13) >= 2;
        }
        accounts
            .rewards
            .spot
            .user_states
            .entry(USER)
            .or_default()
            .insert(
                token,
                SpotBalance {
                    total: v(15),
                    hold: v(16),
                    entry_ntl: 0,
                },
            );
        let mut reserves = Reserves(BTreeMap::new());
        if f[12] != "-1" {
            reserves.0.insert(token, v(12));
        }
        let mut book = Ledgers {
            blp: Some(&mut reserves),
            ..Default::default()
        };
        let mut state = state();
        state.spot.frozen.truncate(2);
        let mut gate = Admission {
            overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
            aliases: empty_table(),
            restricted: &BTreeSet::new(),
            selector: &Default::default(),
            state: &mut state,
            accounts: &mut accounts,
        };
        let called = Cell::new(false);
        let applied = Cell::new(false);
        let strings = [(8, text.as_bytes())];
        let checked = gate.handle(
            ActionView {
                strings: &strings,
                ..ActionView::inline(&raw)
            },
            USER,
            &ctx,
            unexpected,
            |call| call,
        );
        let result = checked.and_then(|out| {
            let HandlerResult::Forwarded(call) = out else {
                panic!("{line}")
            };
            assert_eq!((call.original, call.effective), (USER, ALIAS));
            gate.resume_bole(
                call,
                &ctx,
                &mut book,
                |gate, _, request| {
                    called.set(true);
                    assert_eq!(request.user, USER);
                    assert_eq!(request.token, token);
                    assert_eq!(request.operation as u64, v(1));
                    assert_eq!(request.amount, (v(31) != 0).then(|| v(32)), "{line}");
                    assert_eq!(
                        request.available,
                        matches!(v(1), 1 | 2).then(|| v(33)),
                        "{line}"
                    );
                    assert_eq!(request.vault_mode_one, v(34) != 0, "{line}");
                    assert_eq!(request.now.seconds, v(11) as u32);
                    assert_eq!(gate.accounts.outcomes.split_count, v(35), "{line}");
                    assert_eq!(gate.accounts.windows.moves, u64::from(f[36].contains('p')));
                    match v(17) {
                        3 => Err(v(18) as u8),
                        2 => Ok(None),
                        _ => Ok(Some(Plan {
                            amount: v(19),
                            check_spot: v(20) != 0,
                            update: request,
                        })),
                    }
                },
                |_, _, request, plan| {
                    applied.set(true);
                    assert_eq!(request, plan.update);
                    assert_eq!(plan.amount, v(19));
                    v(21) as u8
                },
            )
        });
        let expected = match v(23) {
            0 => Ok(()),
            0xf1 => Err(BorrowLend(v(24) as u8)),
            0x154 => Err(Overflow(v(24))),
            tag => Err(Rejected(tag as u16)),
        };
        assert_eq!(result, expected, "{line}");
        let window = accounts.borrow_lend.users.get(&USER);
        assert_eq!(
            window.is_some(),
            f[9] != "-1" || f[36].contains('u'),
            "{line}"
        );
        assert_eq!(window.map_or(0, |w| w.count), v(25), "{line}");
        assert_eq!(accounts.borrow_lend.global.count, v(26), "{line}");
        assert_eq!(window.map_or(0, |w| w.time.seconds), v(27) as u32, "{line}");
        assert_eq!(
            accounts.borrow_lend.global.time.seconds,
            v(28) as u32,
            "{line}"
        );
        assert_eq!(accounts.windows.accepted, v(29), "{line}");
        assert_eq!(accounts.outcomes.split_count, v(30), "{line}");
        assert_eq!(
            accounts.windows.users.contains_key(&USER),
            f[36].contains('w'),
            "{line}"
        );
        assert_eq!(
            accounts.windows.moves,
            2 * u64::from(f[36].contains('r')),
            "{line}"
        );
        assert_eq!(called.get(), f[36].contains('q'), "{line}");
        assert_eq!(applied.get(), f[36].contains('a'), "{line}");
    }
}

#[test]
fn bole_string_sentinel_precision_and_corrupt_referents() {
    let mut raw = bytes(74);
    put(&mut raw, 32, 1);
    raw[40] = 2;
    let mut ctx = HandlerContext::default();
    ctx.token_decimals.insert(1, 2);
    let convert = |raw: &[u8], value: &[u8]| {
        Admission {
            overrides: Overrides::Tree(&BTreeMap::new()),
            aliases: empty_table(),
            restricted: &BTreeSet::new(),
            selector: &Default::default(),
            state: &mut state(),
            accounts: &mut AccountState::default(),
        }
        .handle(
            ActionView {
                strings: &[(8, value)],
                ..ActionView::inline(raw)
            },
            USER,
            &ctx,
            unexpected,
            |call| match call.arguments {
                HandlerArgs::SystemBole {
                    amount,
                    token,
                    kind,
                } => {
                    assert_eq!((token, kind), (1, 2));
                    amount
                }
                _ => panic!("unexpected borrow/lend arguments"),
            },
        )
        .map(|out| match out {
            HandlerResult::Forwarded(amount) => amount,
            _ => panic!("expected converted amount"),
        })
    };
    for (amount, expected) in [
        ("1.23", Ok(Some(123))),
        ("0", Err(Rejected(0x172))),
        ("1.230009", Err(Rejected(0xac))),
        ("-5", Err(Rejected(0xac))),
        ("NaN", Err(Rejected(0xb0))),
    ] {
        put(&mut raw, 8, amount.len() as u64);
        put(&mut raw, 24, amount.len() as u64);
        assert_eq!(convert(&raw, amount.as_bytes()), expected);
    }
    put(&mut raw, 24, 100);
    assert_eq!(convert(&raw, b"42"), Err(InvalidReference(8)));
    assert_eq!(convert(&raw, &[0xff; 100]), Err(InvalidText(8)));
    put(&mut raw, 24, u64::MAX);
    assert_eq!(convert(&raw, b""), Err(Rejected(0x158)));
    put(&mut raw, 8, 1 << 63);
    assert_eq!(convert(&raw, b""), Ok(None));
    for size in 8..41 {
        assert_eq!(convert(&raw[..size], b""), Err(Truncated));
    }
    put(&mut raw, 32, 3);
    assert_eq!(convert(&raw[..40], b""), Err(Rejected(0xfa)));
}

#[test]
fn bole_user_rejection_skips_even_an_invalid_global_period() {
    let mut accounts = AccountState::default();
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::new()),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut accounts,
    };
    let ctx = HandlerContext {
        now: Moment::new(719_163, 12, 0),
        transfer_classes: BTreeMap::from([(USER, 0)]),
        borrow_lend: Some(Settings {
            limits: Limits {
                periods_ms: [1000, 0],
                maxima: [1, 1],
            },
            block_borrow: false,
            require_supply_liquidity: false,
            enabled: true,
            block_borrow_and_withdraw: false,
        }),
        ..Default::default()
    };
    for (kind, expected) in [
        (4, InvalidRows),
        (0, InvalidAccountPeriod),
        (0, BorrowLend(9)),
    ] {
        let mut raw = bytes(56);
        raw[32] = kind;
        let HandlerResult::Forwarded(call) = gate
            .handle(ActionView::inline(&raw), USER, &ctx, unexpected, |call| {
                call
            })
            .unwrap()
        else {
            panic!("expected shared entry")
        };
        assert_eq!(
            gate.resume_bole::<_, ()>(
                call,
                &ctx,
                &mut Ledgers::default(),
                |_, _, _| panic!("unexpected calculation"),
                |_, _, _, _| panic!("unexpected commit")
            ),
            Err(expected)
        );
    }
    assert_eq!(accounts.borrow_lend.users[&USER].count, 2);
    assert_eq!(accounts.borrow_lend.global.count, 0);
}
