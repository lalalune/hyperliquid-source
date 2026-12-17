use super::*;
use crate::{
    account_windows::Limits,
    aliases::{AliasTable, Overrides},
    checks::{DexState, TradingState},
    outcome::Outcome,
    selection::{ActionView, DispatchError::*, SelectorState},
    set_referrer::Moment,
};
use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
use std::{cell::RefCell, collections::BTreeSet};

const USER: Address = [1; 20];

#[derive(Default)]
struct Snapshot {
    dexes: Vec<Dex>,
    risks: [Risk; 3],
    capacity: Option<(i64, i64)>,
    tokens: BTreeMap<usize, u64>,
    halves: Option<[u64; 2]>,
    fail: bool,
    reject_leg: Option<(usize, Direction)>,
    fund_spot: bool,
    trace: RefCell<Vec<String>>,
}

impl Snapshot {
    fn log(&self, event: String) {
        self.trace.borrow_mut().push(event);
    }
}

impl Book for Snapshot {
    fn dexes(&self) -> &[Dex] {
        &self.dexes
    }

    fn capacity(&self, _: &AccountState, _: usize) -> Option<(i64, i64)> {
        self.capacity
    }

    fn risk(&self, _: &AccountState, _: Address, dex: usize) -> Result<Risk, DispatchError> {
        self.log(format!("r{dex}"));
        Ok(self.risks[dex])
    }

    fn blp_tokens(&self) -> &BTreeMap<usize, u64> {
        &self.tokens
    }

    fn blp_balances(&self, _: Address, token: usize) -> Option<[u64; 2]> {
        self.halves.filter(|_| token < 2)
    }

    fn adjust_blp(&mut self, _: &mut AccountState, _: Address, token: usize, mode: u8) {
        self.log(format!("b{token}.{mode}"));
    }

    fn transfer(
        &mut self,
        gate: &mut Admission<'_>,
        user: Address,
        dex: usize,
        direction: Direction,
        amount: u64,
    ) -> Result<(), DispatchError> {
        let accounts = &mut *gate.accounts;
        let to_spot = u8::from(direction == Direction::ToSpot);
        self.log(format!("t{dex}.{to_spot}.{amount}"));
        if self.fund_spot {
            assert_eq!(direction, Direction::ToSpot);
            let token = self.dexes[dex].token;
            accounts
                .rewards
                .spot
                .user_states
                .entry(user)
                .or_default()
                .insert(
                    token,
                    SpotBalance {
                        total: amount * 100,
                        hold: 0,
                        entry_ntl: 0,
                    },
                );
            self.risks[dex].value -= amount as i64;
        }
        if self.fail || self.reject_leg == Some((dex, direction)) {
            Err(Rejected(0x34))
        } else {
            Ok(())
        }
    }
}

#[test]
fn interpreted_routes_include_ordered_risk_reads_moves_and_both_counters() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../research/work-items/RE-010-node115-account-preparation/moves.tsv"
    );
    let input = std::fs::read_to_string(path).unwrap();
    let mut count = 0;
    for (index, line) in input.lines().enumerate() {
        let row: Vec<_> = line.split_whitespace().collect();
        assert_eq!(row.len(), 22);
        let num = |i: usize| row[i].parse::<u64>().unwrap();
        let signed = |i: usize| row[i].parse::<i64>().unwrap();
        let user = if num(5) != 0 {
            PROTECTED_VAULT_SET_B[0]
        } else {
            USER
        };
        let tokens = num(2);
        let mut book = Snapshot {
            dexes: (0..3)
                .map(|index| Dex {
                    index,
                    token: index % 2,
                })
                .collect(),
            risks: std::array::from_fn(|i| Risk {
                value: signed(12 + i),
                required: signed(15),
                baseline: signed(16),
                has_positions: num(17) & (1 << i) != 0,
            }),
            capacity: (signed(10) >= 0).then(|| (signed(10), signed(11))),
            halves: Some([num(3) & 1, num(3) >> 1]),
            fail: num(6) != 0,
            ..Default::default()
        };
        if tokens != 0 {
            for i in 0..2 {
                book.tokens
                    .insert(i + usize::from(tokens > 4), (tokens >> i) & 1);
            }
        }
        let mut state = AccountState::default();
        state.windows.moves = if num(7) != 0 { u64::MAX - 1 } else { 7 };
        state.windows.users.entry(user).or_default().moves = if num(7) != 0 { u64::MAX } else { 3 };
        for token in 0..2 {
            state
                .rewards
                .spot
                .user_states
                .entry(user)
                .or_default()
                .insert(
                    token,
                    SpotBalance {
                        total: num(8),
                        hold: num(9),
                        entry_ntl: 0,
                    },
                );
        }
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
            accounts: &mut state,
        };
        let route = Route {
            user,
            token: num(18) as usize,
            class_four: num(1) != 0,
            in_overrides: num(4) != 0,
        };
        let dex = (num(0) == 0).then_some(0);
        route.sweep(&mut gate, &mut book).unwrap();
        route
            .prepare_token(&mut gate, &mut book, route.token, dex, num(0) == 2)
            .unwrap();
        book.log("inner".into());
        route
            .restore_token(&mut gate, &mut book, route.token, dex)
            .unwrap();
        assert_eq!(book.trace.into_inner().join(","), row[21], "case {index}");
        assert_eq!(state.windows.moves, num(19), "case {index}");
        assert_eq!(state.windows.users[&user].moves, num(20), "case {index}");
        count += 1;
    }
    assert_eq!(count, 768);
}

#[test]
fn restore_after_all_five_arms_without_reentering_admission() {
    let mut ctx = HandlerContext {
        now: Moment::new(719_163, 0, 0),
        account_limits: Some(Limits {
            periods_ms: [1000, 2000],
            maxima: [1, 1],
        }),
        transfer_classes: BTreeMap::from([(USER, 4)]),
        token_decimals: BTreeMap::from([(0, 5)]),
        ..Default::default()
    };
    for arm in [7u64, 44, 62, 79, 91] {
        let mut bytes = [0; 160];
        bytes[..8].copy_from_slice(&(arm + 0x86).to_le_bytes());
        let mut state = TradingState::default();
        state.dexes.push(DexState::default());
        state.spot.pairs = vec![[1, 0], [2, 0]];
        state.spot.frozen = vec![None; 3];
        state.users.insert(USER, None);
        let mut accounts = AccountState::default();
        accounts.staking.native_token_exists = true;
        let mut book = Snapshot {
            dexes: vec![Dex { index: 0, token: 0 }],
            tokens: BTreeMap::from([(0, 0)]),
            ..Default::default()
        };
        if arm == 7 {
            accounts.weight_ledger = Some(node115_quantity_source::Context {
                accounts: BTreeMap::new(),
                reserves: BTreeMap::new(),
                oracles: vec![],
                cap: 0,
            });
            bytes[0x28] = 3;
            bytes[0x40] = 5;
        }
        if arm == 91 {
            bytes[8] = 70;
            accounts.rewards.spot.tokens.push(SpotTokenSpec {
                name: "test".into(),
                sz_decimals: 1,
                wei_decimals: 3,
            });
            ctx.transfer_classes.insert(USER, 3);
            book.fund_spot = true;
            book.risks[0].value = 1;
        }
        if arm == 44 {
            bytes[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
            bytes[0x24] = 1;
        }
        if arm == 79 {
            let tracker = &mut accounts.outcomes;
            tracker.user_enabled = true;
            tracker.outcomes.insert(
                7,
                Outcome {
                    tokens: [1, 2],
                    ..Default::default()
                },
            );
            tracker
                .token_spot_pairs
                .extend([(1, vec![0]), (2, vec![1])]);
            bytes[8..16].copy_from_slice(&(1u64 << 63).to_le_bytes());
            bytes[0x20] = 1;
            bytes[0x28] = 7;
            accounts
                .rewards
                .spot
                .user_states
                .entry(USER)
                .or_default()
                .insert(
                    0,
                    SpotBalance {
                        total: 100_000,
                        hold: 0,
                        entry_ntl: 0,
                    },
                );
        }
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
            state: &mut state,
            accounts: &mut accounts,
        };
        let view = ActionView {
            strings: &[(0x10, b"1"), (0x18, b"abc"), (0x30, b"trial")],
            ..ActionView::inline(&bytes)
        };
        let HandlerResult::Forwarded(call) = gate
            .handle(view, USER, &ctx, |_, _| unreachable!(), |call| call)
            .unwrap()
        else {
            panic!("missing continuation")
        };
        let result = gate.resume_account(call, &ctx, &mut book, |gate, book, args| {
            assert!(matches!(
                args,
                HandlerArgs::UserOutcome(UserOutcome::Split { .. })
            ));
            assert_eq!(gate.accounts.outcomes.split_count, 1);
            book.log("inner".into());
            book.halves = Some([9, 0]);
            Err::<(), _>(Rejected(0x155))
        });
        let expected = match arm {
            7 => Err(Rejected(0x15a)),
            44 => Err(Overflow(u64::MAX)),
            79 => Err(Rejected(0x155)),
            91 => {
                assert_eq!(gate.accounts.staking.user_balances[&USER], 70);
                assert_eq!(gate.accounts.rewards.spot.user_states[&USER][&0].total, 30);
                Ok(HandlerResult::Success)
            }
            _ => Err(Rejected(0x30)),
        };
        assert_eq!(result, expected, "arm {arm}");
        assert_eq!(gate.accounts.windows.accepted, 1);
        assert_eq!(gate.accounts.windows.moves, 3);
        assert_eq!(gate.accounts.outcomes.split_count, 0);
        let trace = book.trace.into_inner().join(",");
        let expected = match arm {
            91 => "r0,t0.1.1,r0",
            7 | 44 => "b0.2,b0.1,b0.3,r0,b0.2,b0.1",
            79 => "b0.2,b0.1,b0.3,b0.0,inner,b0.2",
            _ => "b0.2,b0.1,b0.3,b0.2,b0.1",
        };
        assert_eq!(trace, expected, "arm {arm}");
    }
}

#[test]
fn class_two_order_compensates_only_a_failed_second_leg() {
    for (reject_leg, expected) in [
        (Some((0, Direction::ToSpot)), vec!["r0", "t0.1.11"]),
        (
            Some((1, Direction::FromSpot)),
            vec!["r0", "t0.1.11", "t1.0.11", "t0.0.11"],
        ),
        (None, vec!["r0", "t0.1.11", "t1.0.11"]),
    ] {
        let mut gate = Admission {
            overrides: Overrides::Tree(&BTreeMap::new()),
            aliases: AliasTable {
                rows: &[],
                buckets: &[],
                controls: &[],
                seeds: [0; 2],
            },
            restricted: &BTreeSet::new(),
            selector: &SelectorState::default(),
            state: &mut TradingState::default(),
            accounts: &mut AccountState::default(),
        };
        let ctx = HandlerContext {
            transfer_classes: [(USER, 2)].into(),
            ..Default::default()
        };
        let mut book = Snapshot {
            dexes: vec![Dex { index: 0, token: 0 }, Dex { index: 1, token: 0 }],
            reject_leg,
            ..Default::default()
        };
        book.risks[0].value = 11;
        let status = gate
            .with_order_account(
                USER,
                &ctx,
                &mut book,
                OrderLocation::Perpetual(1),
                true,
                |gate, book| {
                    assert_eq!(gate.accounts.outcomes.split_count, 1);
                    assert_eq!(*book.trace.borrow(), expected);
                    (0xc8, false)
                },
            )
            .unwrap();
        assert_eq!(status, 0xc8);
        assert_eq!(gate.accounts.outcomes.split_count, 0);
        assert_eq!(gate.accounts.windows.moves, 1);
        assert_eq!(gate.accounts.windows.users[&USER].moves, 1);
        assert_eq!(*book.trace.borrow(), expected);
    }
}

fn withdraw3_gate(
    overrides: &BTreeMap<Address, Address>,
    test: impl FnOnce(&mut Admission<'_>, &mut HandlerContext, ActionView<'_>),
) {
    let mut gate = Admission {
        overrides: Overrides::Tree(overrides),
        aliases: AliasTable {
            rows: &[],
            buckets: &[],
            controls: &[],
            seeds: [0; 2],
        },
        restricted: &BTreeSet::new(),
        selector: &SelectorState::default(),
        state: &mut TradingState::default(),
        accounts: &mut AccountState::default(),
    };
    gate.state.dexes.push(DexState::default());
    let mut bytes = [0xab; 64];
    bytes[..8].copy_from_slice(&0xb6u64.to_le_bytes());
    test(
        &mut gate,
        &mut HandlerContext::default(),
        ActionView::inline(&bytes),
    );
}

#[test]
fn withdraw3_zero_descriptor_bypasses_windows_without_time_or_limits() {
    withdraw3_gate(&BTreeMap::new(), |gate, ctx, view| {
        gate.state.users.insert(USER, None);
        for (class, flag_7b8, flag_7b9) in [
            (0, false, false),
            (1, false, false),
            (2, false, false),
            (3, false, true),
            (4, true, false),
        ] {
            ctx.transfer_classes.insert(USER, class);
            ctx.flag_7b8 = flag_7b8;
            ctx.flag_7b9 = flag_7b9;
            let result = gate.handle(view, USER, ctx, |_, _| unreachable!(), |c| c.arguments);
            assert_eq!(
                result,
                Ok(HandlerResult::Forwarded(HandlerArgs::Borrowed(
                    &view.bytes[8..]
                )))
            );
        }
        assert!(gate.accounts.windows.users.is_empty());
    });
}

#[test]
fn withdraw3_effective_admission_precedes_original_windows_then_dex_lookup() {
    let owner = [2; 20];
    withdraw3_gate(&[(USER, owner)].into(), |gate, ctx, view| {
        gate.state.users.insert(owner, None);
        gate.state.dexes[0].approvals = Some(BTreeMap::new());
        let handle = |gate: &mut Admission<'_>, ctx: &HandlerContext| {
            gate.handle(view, USER, ctx, |_, _| unreachable!(), |c| c)
        };
        assert!(matches!(handle(gate, ctx), Err(Rejected(0x19d))));
        gate.state.dexes[0].approvals = None;
        ctx.transfer_classes = [(USER, 3), (owner, 0)].into();
        ctx.now = Moment::new(719_163, 0, 0);
        ctx.account_limits = Some(Limits {
            periods_ms: [1000, 2000],
            maxima: [0, 0],
        });
        assert!(matches!(handle(gate, ctx), Err(Rejected(0x186))));
        assert_eq!(gate.state.users[&owner], Some(true));
        let row = gate.accounts.windows.users[&USER];
        assert_eq!((row.windows.map(|w| w.count), row.accepted), ([1, 1], 0));
        assert!(!gate.accounts.windows.users.contains_key(&owner));
        ctx.account_limits.as_mut().unwrap().maxima = [0, 2];
        let HandlerResult::Forwarded(call) = handle(gate, ctx).unwrap() else {
            panic!()
        };
        assert_eq!((call.original, call.effective), (USER, owner));
        let result = gate.resume_account(
            call,
            ctx,
            &mut Snapshot::default(),
            |_, _, _| -> Result<(), _> { unreachable!() },
        );
        assert_eq!(result, Err(MissingDexRoot));
        ctx.transfer_classes.remove(&USER);
        assert!(matches!(handle(gate, ctx), Err(InvalidReference(0x3c))));
        let row = gate.accounts.windows.users[&USER];
        assert_eq!((row.windows.map(|w| w.count), row.accepted), ([2, 2], 1));
        assert_eq!(
            (gate.accounts.windows.accepted, gate.accounts.windows.moves),
            (1, 0)
        );
    });
}

#[test]
fn withdraw3_restores_root_even_after_inner_or_move_rejection() {
    for (class, expected) in [
        (3, "r0,r0,inner,r0,t0.1.11"),
        (4, "b1.2,b1.1,b1.3,inner,r0,t0.1.11,b1.2"),
    ] {
        withdraw3_gate(&BTreeMap::new(), |gate, ctx, view| {
            gate.state.users.insert(USER, None);
            ctx.transfer_classes.insert(USER, class);
            ctx.flag_7b8 = class != 4;
            ctx.flag_7b9 = class == 4;
            ctx.now = Moment::new(719_163, 0, 0);
            ctx.account_limits = Some(Limits {
                periods_ms: [1000, 2000],
                maxima: [1, 0],
            });
            let mut book = Snapshot {
                dexes: vec![Dex { index: 0, token: 1 }, Dex { index: 1, token: 0 }],
                tokens: [(1, 0)].into(),
                reject_leg: Some((0, Direction::ToSpot)),
                ..Default::default()
            };
            let HandlerResult::Forwarded(call) = gate
                .handle(view, USER, ctx, |_, _| unreachable!(), |c| c)
                .unwrap()
            else {
                panic!()
            };
            let inner = if class == 3 {
                Ok(7)
            } else {
                Err(Rejected(0x5d))
            };
            let result = gate.resume_account(call, ctx, &mut book, |gate, book, args| {
                assert_eq!(args, HandlerArgs::Borrowed(&view.bytes[8..]));
                assert_eq!(gate.accounts.windows.users[&USER].moves, 2);
                book.log("inner".into());
                book.halves = Some([9, 0]);
                book.risks[0].value = 11;
                inner
            });
            assert_eq!(result, inner.map(HandlerResult::Forwarded));
            assert_eq!(gate.accounts.windows.users[&USER].moves, 3);
            assert_eq!(book.trace.into_inner().join(","), expected);
        });
    }
}
