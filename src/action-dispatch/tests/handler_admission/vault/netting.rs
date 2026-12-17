use super::*;
use action_dispatch::vault::netting::{
    Details, Diagnostic, Effects, Fees, Fill, Market, Netting, Request,
};
use node115_quantity_source::Position;

const A: Address = [6; 20];
const B: Address = [7; 20];
const C: Address = [8; 20];

#[derive(Default)]
struct Exchange {
    events: Vec<(u8, usize)>,
    captured: Vec<Fill>,
}

impl Effects for Exchange {
    fn record(&mut self, rows: &[Fill], flags: u32) {
        assert_eq!(flags, 0x50005);
        self.events.push((1, rows[0].asset));
        self.captured.extend(rows);
    }

    fn finish(&mut self) {
        self.events.push((2, 0));
    }
}

fn positions(values: &[i64]) -> Account {
    Account {
        base: 10_000,
        positions: values
            .iter()
            .enumerate()
            .map(|(i, &size)| Position {
                key: i as u64,
                tag: 0,
                divisor: 10,
                size,
            })
            .collect(),
    }
}

fn two_users(
    accounts: &mut action_dispatch::accounts::AccountState,
    price: i64,
    sizes: [i64; 2],
) -> Request {
    let ledger = accounts.weight_ledger.as_mut().unwrap();
    ledger.oracles = vec![price];
    ledger.accounts.insert(A, positions(&sizes[..1]));
    ledger.accounts.insert(B, positions(&sizes[1..]));
    Request {
        children: BTreeSet::from([A, B]),
        perps: BTreeSet::from([0]),
    }
}

#[test]
fn netting_uses_first_key_as_live_counterparty_and_records_after_all_fills() {
    let (mut state, mut accounts, ctx) = setup();
    let ledger = accounts.weight_ledger.as_mut().unwrap();
    ledger.oracles = vec![5, 7];
    ledger.accounts.insert(A, positions(&[2, -3]));
    ledger.accounts.insert(B, positions(&[9, -2]));
    ledger.accounts.insert(C, positions(&[-3, 1]));
    accounts.vaults.rows.insert(
        USER,
        Vault {
            mode: 2,
            children: BTreeSet::from([A, B, C]),
            ..Default::default()
        },
    );
    let mut gate = gate!(state, accounts);
    let mut raw = bytes(13);
    put(&mut raw, 0x18, 3);
    put(&mut raw, 0x30, 2);
    let mut rows = vec![0, 0, 0, 0, 1, 0, 0, 0];
    rows.extend_from_slice([A, B, C].as_flattened());
    let HandlerResult::Forwarded(HandlerArgs::NetChildVaultPositions(request)) = vault_action(
        &mut gate,
        &ctx,
        ActionView {
            rows: &rows,
            ..ActionView::inline(&raw)
        },
    )
    .unwrap() else {
        panic!()
    };
    let mut effects = Exchange::default();
    let mut book = Netting {
        next_id: 10,
        ..Default::default()
    };
    let result = gate
        .finish_child_netting(request, &ctx, &mut book, &mut effects)
        .unwrap();
    assert_eq!(effects.events, [(1, 0), (1, 1), (2, 0)]);
    assert_eq!(book.next_id, 18);
    assert_eq!(
        effects.captured,
        result.fills.into_values().flatten().collect::<Vec<_>>()
    );
    for (i, (users, before, later, quantity, price)) in [
        ([A, B], [2, 9], 1, 7, 5),
        ([C, A], [-3, 9], 0, 5, 5),
        ([B, A], [-2, -3], 0, 1, 7),
        ([A, C], [-4, 1], 1, 2, 7),
    ]
    .into_iter()
    .enumerate()
    {
        let fill = effects.captured[i];
        assert_eq!(fill.sides.map(|s| s.user), users);
        assert_eq!(fill.sides.map(|s| s.before), before);
        assert_eq!(
            fill.sides.map(|s| s.id),
            [10 + 2 * i as u64, 11 + 2 * i as u64]
        );
        assert_eq!(
            (fill.price, fill.quantity, fill.notional, fill.later_side),
            (price, quantity, price * quantity, later)
        );
        assert_eq!(Some(fill.time), ctx.now);
    }
    let ledger = gate.accounts.weight_ledger.as_ref().unwrap();
    for (user, expected) in [(A, [4, -2]), (B, [2, -1]), (C, [2, -1])] {
        assert_eq!(
            ledger.accounts[&user].positions,
            positions(&expected).positions
        );
    }
}

#[test]
fn netting_margin_floor_and_notional_failure_consume_both_ids() {
    for (user, balance, accepted) in [
        (A, -100, true),
        (A, -101, false),
        (B, -102, true),
        (B, -103, false),
    ] {
        let (mut state, mut accounts, ctx) = setup();
        let request = two_users(&mut accounts, 1, [0, 2]);
        let ledger = accounts.weight_ledger.as_mut().unwrap();
        ledger.accounts.get_mut(&user).unwrap().base = balance;
        let mut gate = gate!(state, accounts);
        let mut book = Netting {
            next_id: u64::MAX - 1,
            ..Default::default()
        };
        let r = gate
            .finish_child_netting(request, &ctx, &mut book, &mut Exchange::default())
            .unwrap();
        assert_eq!(book.next_id, u64::MAX);
        assert_eq!(!r.fills.is_empty(), accepted);
        if accepted {
            assert_eq!(r.fills[&0][0].sides.map(|s| s.id), [u64::MAX - 1, u64::MAX]);
        }
    }
    for (price, sizes) in [(i64::MAX, [0, 2]), (-1, [0, 5]), (i64::MAX, [0, 8])] {
        let (mut state, mut accounts, ctx) = setup();
        let request = two_users(&mut accounts, price, sizes);
        let mut gate = gate!(state, accounts);
        let mut book = Netting::default();
        let mut effects = Exchange::default();
        let r = gate
            .finish_child_netting(request, &ctx, &mut book, &mut effects)
            .unwrap();
        assert_eq!(book.next_id, 2);
        assert!(r.fills.is_empty());
        assert_eq!(effects.events, [(2, 0)]);
    }
}

#[test]
fn netting_rejects_isolated_deficit_and_still_checks_second_side() {
    let (mut state, mut accounts, ctx) = setup();
    let request = two_users(&mut accounts, 100, [0, 2]);
    let ledger = accounts.weight_ledger.as_mut().unwrap();
    ledger.accounts.get_mut(&B).unwrap().positions[0].tag = 1;
    let mut gate = gate!(state, accounts);
    let mut book = Netting::default();
    // Value arm closes one contract. The projected accumulator becomes
    // -201. The remaining position contributes 100, for a margin of -101.
    book.details.insert(
        (B, 0),
        Details {
            accumulator: -301,
            ..Default::default()
        },
    );
    let r = gate
        .finish_child_netting(request.clone(), &ctx, &mut book, &mut Exchange::default())
        .unwrap();
    assert!(r.fills.is_empty());
    let ledger = gate.accounts.weight_ledger.as_mut().unwrap();
    assert_eq!(ledger.accounts[&B].positions[0].size, 2);
    ledger.accounts.get_mut(&A).unwrap().base = -101;
    ledger.accounts.get_mut(&B).unwrap().positions[0].tag = 0;
    ledger.accounts.get_mut(&B).unwrap().positions[0].divisor = 0;
    assert_eq!(
        gate.finish_child_netting(request, &ctx, &mut book, &mut Exchange::default()),
        Err(VaultArithmetic)
    );
    assert_eq!(book.next_id, 4);
}

#[test]
fn netting_skips_equal_and_mode_two_before_allocating_ids() {
    for (mode, market_mode, sizes, count) in
        [(2, 2, [1, 4], 0), (3, 2, [1, 4], 2), (2, 1, [4, 4], 0)]
    {
        let (mut state, mut accounts, mut ctx) = setup();
        ctx.mode_b9a = mode;
        let request = two_users(&mut accounts, 1, sizes);
        let mut gate = gate!(state, accounts);
        let mut book = Netting {
            markets: vec![Market {
                mode: market_mode,
                ..Default::default()
            }],
            ..Default::default()
        };
        gate.finish_child_netting(request, &ctx, &mut book, &mut Exchange::default())
            .unwrap();
        assert_eq!(book.next_id, count);
    }
}

#[test]
fn netting_uses_rounded_reciprocal_and_saturates_sums_in_key_order() {
    let (mut state, mut accounts, ctx) = setup();
    let ledger = accounts.weight_ledger.as_mut().unwrap();
    ledger.oracles = vec![1];
    let children: BTreeSet<_> = (10..59).map(|i| [i; 20]).collect();
    for &key in &children {
        ledger.accounts.insert(key, positions(&[1]));
    }
    let mut gate = gate!(state, accounts);
    let mut book = Netting::default();
    let request = Request {
        children,
        perps: BTreeSet::from([0]),
    };
    let result = gate
        .finish_child_netting(request, &ctx, &mut book, &mut Exchange::default())
        .unwrap();
    // 49 * binary64(1 / 49) is strictly below one.
    assert_eq!(result.fills[&0].len(), 48);
    assert_eq!(result.fills[&0][47].sides[0].before, 48);
    let ledger = gate.accounts.weight_ledger.as_mut().unwrap();
    ledger.oracles = vec![4];
    for (user, size) in [(A, i64::MAX), (B, i64::MAX), (C, i64::MIN)] {
        ledger.accounts.insert(user, positions(&[size]));
    }
    let request = Request {
        children: BTreeSet::from([A, B, C]),
        perps: BTreeSet::from([0]),
    };
    let result = gate
        .finish_child_netting(request, &ctx, &mut book, &mut Exchange::default())
        .unwrap();
    assert_eq!(result.diagnostics, [Diagnostic::SumOverflow]);
    assert!(result.fills.is_empty());
    assert_eq!(book.next_id, 100);
}

#[test]
fn netting_saturates_a_difference_before_the_unsigned_product_guard() {
    let (mut state, mut accounts, ctx) = setup();
    // Two large positive sizes saturate. The negative sizes bring the
    // sum to -9. The target is -2, so B's difference exceeds i64::MAX.
    let ledger = accounts.weight_ledger.as_mut().unwrap();
    ledger.oracles = vec![4];
    for (user, size) in [(A, i64::MAX), (B, i64::MAX), (C, i64::MIN), ([9; 20], -8)] {
        ledger.accounts.insert(user, positions(&[size]));
    }
    let mut gate = gate!(state, accounts);
    let mut book = Netting::default();
    let mut effects = Exchange::default();
    let request = Request {
        children: BTreeSet::from([A, B, C, [9; 20]]),
        perps: BTreeSet::from([0]),
    };
    // At a low mark the last candidate reaches the account fold, whose
    // signed product for A is invalid. The first two failed product checks
    // and this candidate all consume their IDs.
    assert_eq!(
        gate.finish_child_netting(request.clone(), &ctx, &mut book, &mut effects),
        Err(VaultArithmetic)
    );
    assert_eq!(book.next_id, 6);
    gate.accounts.weight_ledger.as_mut().unwrap().oracles[0] = i64::MAX;
    let r = gate
        .finish_child_netting(request, &ctx, &mut book, &mut effects)
        .unwrap();
    assert_eq!(
        r.diagnostics,
        [Diagnostic::SumOverflow, Diagnostic::DifferenceOverflow]
    );
}

#[test]
fn netting_charges_each_side_before_its_trade_then_splits_the_combined_fee() {
    use action_dispatch::set_referrer;
    let (mut state, mut accounts, mut ctx) = setup();
    ctx.mode_b9a = 1;
    let request = two_users(&mut accounts, 5, [0, 8]);
    let mut book = Netting::default();
    book.active_users.insert(B);
    book.absolute_sizes.insert(0, 8);
    book.absolute_notionals.insert(0, 40);
    accounts.sub_accounts.default_rates = [-0.15, 0.75, 0., 0.];
    accounts.fees.templates.push([-0.15, 0.5, 0., 0.]);
    accounts.fees.referrer_keep = 0.2;
    accounts
        .referred
        .insert(A, set_referrer::User { referrer: Some(C) });
    let mut effects = Exchange::default();
    let mut gate = gate!(state, accounts);
    let mut raw = bytes(55);
    for (i, text) in [(8, "0.5"), (0x20, "-0.15"), (0x38, "0"), (0x50, "0")] {
        put(&mut raw, i + 16, text.len() as u64);
    }
    let result = gate.handle(
        ActionView {
            strings: &[(8, b"0.5"), (0x20, b"-0.15"), (0x38, b"0"), (0x50, b"0")],
            ..ActionView::inline(&raw)
        },
        A,
        &ctx,
        unexpected,
        |_| panic!("unexpected continuation"),
    );
    assert_eq!(result, Ok(HandlerResult::<()>::Success));
    let result = gate
        .finish_child_netting(request, &ctx, &mut book, &mut effects)
        .unwrap();
    assert_eq!(
        result.fills[&0][0].fees,
        [
            Some(Fees {
                debit: 15,
                trial: 5,
                referral: Some((C, 2)),
                distribution: [0, 8],
                ..Default::default()
            }),
            Some(Fees {
                rebate: 3,
                distribution: [0, -3],
                ..Default::default()
            })
        ]
    );
    let ledger = &gate.accounts.weight_ledger.as_ref().unwrap().accounts;
    assert_eq!([ledger[&A].base, ledger[&B].base], [9965, 10023]);
    assert_eq!([ledger[&RECIPIENT].base, ledger[&REMAINDER].base], [1, 4]);
    assert_eq!(
        (
            gate.accounts.vaults.aggregate,
            gate.accounts.vaults.fee_value
        ),
        (-7, 7)
    );
    assert_eq!(book.active_users, BTreeSet::from([A, B]));
    assert_eq!(book.position_counts, BTreeMap::from([(A, 1), (B, 1)]));
    assert_eq!(
        (book.absolute_sizes[&0], book.absolute_notionals[&0]),
        (8, 40)
    );
    assert_eq!(book.zero_fee_volume, 0);
}

fn quantity_group(quantity: i64, aggregate: u64) -> node115_quantity_notification::Group {
    use node115_quantity_notification::{Group, Row};
    Group {
        rows: BTreeMap::from([(
            0,
            Row {
                multiplier: 5,
                sides: [60, 20],
                budgets: [0, 0],
                quantity,
                divisor: 2.try_into().unwrap(),
            },
        )]),
        aggregate,
    }
}

#[test]
fn netting_crosses_zero_with_separate_quantity_and_position_state() {
    let (mut state, mut accounts, ctx) = setup();
    let request = two_users(&mut accounts, 5, [-4, 4]);
    let mut book = Netting {
        active_users: BTreeSet::from([A, B, C]),
        zero_fee_volume: u64::MAX - 1,
        ..Default::default()
    };
    book.absolute_sizes.insert(0, 8);
    book.absolute_notionals.insert(0, 40);
    book.details.insert(
        (A, 0),
        Details {
            word20: 99,
            word28: 42,
            word30: 18,
            ..Default::default()
        },
    );
    // The old quantity has the opposite sign from the position. Its cost
    // is 30. Adding the new 10 first saturates, then 30 is subtracted.
    book.quantities.insert(A, quantity_group(3, u64::MAX - 4));
    book.quantities.insert(B, quantity_group(4, 0));
    let mut gate = gate!(state, accounts);
    gate.finish_child_netting(request, &ctx, &mut book, &mut Exchange::default())
        .unwrap();
    assert_eq!(book.active_users, BTreeSet::from([C]));
    assert_eq!(book.position_counts, BTreeMap::from([(A, 0), (B, 0)]));
    assert_eq!(book.quantities[&A].aggregate, u64::MAX - 30);
    assert_eq!(book.quantities[&B].aggregate, 0);
    assert_eq!(book.quantities[&A].rows[&0].quantity, 0);
    let row = book.details[&(A, 0)];
    assert_eq!((row.word20, row.word28, row.word30), (0, 0, 18));
    assert_eq!(
        (book.absolute_sizes[&0], book.absolute_notionals[&0]),
        (0, 0)
    );
    assert_eq!(book.zero_fee_volume, u64::MAX);
}

#[test]
fn netting_miss_initializes_the_divisor_before_changing_the_isolated_size() {
    let (mut state, mut accounts, ctx) = setup();
    let request = two_users(&mut accounts, 5, [0, 8]);
    accounts.weight_ledger.as_mut().unwrap().accounts.remove(&A);
    let mut book = Netting {
        markets: vec![Market {
            mode: 1,
            table_id: 71,
            first_divisor: Some(10),
        }],
        ..Default::default()
    };
    book.quantities.insert(A, quantity_group(-1, 0));
    let mut gate = gate!(state, accounts);
    let mut effects = Exchange::default();
    gate.accounts.sub_accounts.default_rates[1] = 0.1;
    gate.finish_child_netting(request, &ctx, &mut book, &mut effects)
        .unwrap();
    let account = &gate.accounts.weight_ledger.as_ref().unwrap().accounts[&A];
    assert_eq!(account.base, 0);
    assert_eq!(
        account.positions,
        [Position {
            key: 0,
            size: 4,
            tag: 1,
            divisor: 10
        }]
    );
    let details = book.details[&(A, 0)];
    assert_eq!((details.accumulator, details.word38), (-22, 71));
    let group = &book.quantities[&A];
    // Change divisor first, subtracting 10 from 0, then adding 2.
    // The size update adds 6 to 2 and subtracts the previous cost 2.
    assert_eq!(
        (
            group.rows[&0].divisor.get(),
            group.rows[&0].quantity,
            group.aggregate
        ),
        (10, 4, 6)
    );
}

#[test]
fn netting_special_side_skips_the_fee_and_the_zero_fee_counter_only() {
    for user in node115_quantity_source::SPECIAL {
        let (mut state, mut accounts, ctx) = setup();
        let mut request = two_users(&mut accounts, 5, [0, 8]);
        let ledger = accounts.weight_ledger.as_mut().unwrap();
        let other = ledger.accounts.remove(&B).unwrap();
        ledger.accounts.insert(user, other);
        request.children = BTreeSet::from([A, user]);
        let mut book = Netting::default();
        let mut effects = Exchange::default();
        accounts.sub_accounts.settings.insert(
            user,
            action_dispatch::sub_accounts::AccountSettings {
                rates: [-1e30; 5],
                ..Default::default()
            },
        );
        let mut gate = gate!(state, accounts);
        gate.finish_child_netting(request, &ctx, &mut book, &mut effects)
            .unwrap();
        let fill = effects.captured[0];
        assert_eq!(fill.sides.map(|s| s.user), [A, user]);
        assert_eq!(fill.fees, [Some(Fees::default()), None]);
        let account = &gate.accounts.weight_ledger.as_ref().unwrap().accounts[&user];
        assert_eq!((account.base, account.positions[0].size), (10020, 4));
        assert_eq!(book.zero_fee_volume, 0);
    }
}

#[test]
fn netting_named_dex_requires_both_parts_nonnegative_for_a_split() {
    for (rates, named, remainder, counter) in [
        ([0., 0.25], Some(5), 5, 15),
        ([0., -0.1], None, -2, -3),
        ([-0.35, 0.15], None, -1, -1),
        ([0., 0.], Some(0), 0, 0),
    ] {
        let (mut state, mut accounts, ctx) = setup();
        let request = two_users(&mut accounts, 5, [-4, 4]);
        accounts.vaults.fee_routes = None;
        let mut book = Netting {
            dex_recipient: Some(RECIPIENT),
            ..Default::default()
        };
        let mut effects = Exchange::default();
        accounts.sub_accounts.default_rates[..2].copy_from_slice(&rates);
        book.fee_scales = Some(BTreeMap::new());
        let mut gate = gate!(state, accounts);
        gate.finish_child_netting(request, &ctx, &mut book, &mut effects)
            .unwrap();
        let ledger = &gate.accounts.weight_ledger.as_ref().unwrap().accounts;
        assert_eq!(ledger.get(&RECIPIENT).map(|r| r.base), named);
        assert_eq!(ledger[&[0xfe; 20]].base, remainder);
        assert_eq!(gate.accounts.vaults.fee_value, counter);
        assert!(book.absolute_notionals.is_empty());
    }
}

#[test]
fn netting_rejects_a_high_fee_word_before_charging_the_second_side() {
    for rate in [-1e30, 1e30] {
        let (mut state, mut accounts, ctx) = setup();
        let request = two_users(&mut accounts, 5, [0, 8]);
        let mut effects = Exchange::default();
        let mut row = action_dispatch::sub_accounts::AccountSettings {
            rates: [rate, 0., 0., 0., 0.],
            ..Default::default()
        };
        if rate > 0. {
            row.extra = Some((1.try_into().unwrap(), [2e30; 8]));
        }
        accounts.sub_accounts.settings.insert(B, row);
        let mut gate = gate!(state, accounts);
        let mut book = Netting::default();
        assert_eq!(
            gate.finish_child_netting(request, &ctx, &mut book, &mut effects),
            Err(VaultArithmetic)
        );
        let ledger = &gate.accounts.weight_ledger.as_ref().unwrap().accounts;
        assert_eq!([ledger[&A].base, ledger[&B].base], [9980, 10000]);
        assert!(effects.captured.is_empty());
    }
}

#[test]
fn netting_later_child_takes_the_cross_lane_on_either_side() {
    for (scales, expected) in [
        (None, [25, 25]),
        (Some(BTreeMap::new()), [50, 50]),
        (Some(BTreeMap::from([(9, (3., 0))])), [50, 50]),
        (Some(BTreeMap::from([(0, (2., 0))])), [10, 10]),
        (Some(BTreeMap::from([(0, (0.5, 1))])), [25, 50]),
        (Some(BTreeMap::from([(0, (0.5, 2))])), [25, 50]),
        (Some(BTreeMap::from([(0, (9., 3))])), [0, 50]),
    ] {
        for (sizes, index) in [([0, 8], 1), ([8, 0], 0)] {
            let (mut state, mut accounts, ctx) = setup();
            let request = two_users(&mut accounts, 100, sizes);
            accounts.sub_accounts.default_rates = [0.125, 0., 1., 1.];
            let mut book = Netting {
                dex_recipient: Some(C),
                fee_scales: scales.clone(),
                ..Default::default()
            };
            let mut gate = gate!(state, accounts);
            let r = gate
                .finish_child_netting(request, &ctx, &mut book, &mut Exchange::default())
                .unwrap();
            let fill = r.fills[&0][0];
            assert_eq!(fill.sides[index].user, B);
            assert_eq!(fill.fees[index].unwrap().distribution, expected);
            assert_eq!(fill.fees[1 - index], Some(Fees::default()));
            let ledger = &gate.accounts.weight_ledger.as_ref().unwrap().accounts;
            assert_eq!([ledger[&C].base, ledger[&[0xfe; 20]].base], expected);
        }
    }
}

#[path = "netting/trial.rs"]
mod trial;
