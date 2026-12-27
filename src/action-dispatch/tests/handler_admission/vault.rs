use super::*;
use action_dispatch::{
    account_windows::Limits,
    set_referrer::Moment,
    vault::{FeeRoutes, Vault, Withdrawal},
};
use node115_quantity_source::{Account, Context};
use vaults::deposit::DepositorRecord;

const FEE: u64 = 10_000_000_000;
const RECIPIENT: Address = [4; 20];
const REMAINDER: Address = [5; 20];

fn setup() -> (
    TradingState,
    action_dispatch::accounts::AccountState,
    HandlerContext,
) {
    let mut accounts = action_dispatch::accounts::AccountState::default();
    accounts.vaults.price = Some(1.5);
    accounts.vaults.fee_routes = Some(FeeRoutes {
        rates: vec![(RECIPIENT, 0.25)],
        remainder: REMAINDER,
    });
    accounts.weight_ledger = Some(Context {
        accounts: BTreeMap::from([(
            USER,
            Account {
                base: 10_200_000_000,
                ..Default::default()
            },
        )]),
        reserves: BTreeMap::new(),
        oracles: vec![],
        cap: 0,
    });
    let ctx = HandlerContext {
        now: Moment::new(719_163, 0, 0),
        transfer_classes: BTreeMap::from([(USER, 2)]),
        ..Default::default()
    };
    (state(), accounts, ctx)
}

macro_rules! gate {
    ($state:ident,$accounts:ident) => {
        Admission {
            overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
            aliases: empty_table(),
            restricted: &BTreeSet::new(),
            selector: &Default::default(),
            state: &mut $state,
            accounts: &mut $accounts,
        }
    };
}

fn create(
    gate: &mut Admission<'_>,
    ctx: &HandlerContext,
    name: &str,
    desc: &str,
    initial: u64,
    fee: Option<u64>,
) -> Result<Address, DispatchError> {
    let mut raw = bytes(7);
    raw[8] = fee.is_some() as u8;
    put(&mut raw, 0x10, fee.unwrap_or(u64::MAX));
    put(&mut raw, 0x28, name.len() as u64);
    put(&mut raw, 0x40, desc.len() as u64);
    put(&mut raw, 0x48, initial);
    put(&mut raw, 0x50, 7);
    let strings = [(0x18, name.as_bytes()), (0x30, desc.as_bytes())];
    match vault_action(
        gate,
        ctx,
        ActionView {
            strings: &strings,
            ..ActionView::inline(&raw)
        },
    )? {
        HandlerResult::VaultCreated(key) => Ok(key),
        other => panic!("{other:?}"),
    }
}

fn request(index: usize, key: Address, amount: u64, deposit: bool) -> [u8; 160] {
    let mut raw = bytes(index);
    put(&mut raw, 8, amount);
    raw[16..36].copy_from_slice(&key);
    raw[36] = deposit.into();
    raw
}

fn distribute(
    gate: &mut Admission<'_>,
    ctx: &HandlerContext,
    key: Address,
    amount: u64,
) -> Result<(), DispatchError> {
    let raw = request(42, key, amount, false);
    let result = vault_action(gate, ctx, ActionView::inline(&raw))?;
    assert_eq!(result, HandlerResult::Success);
    Ok(())
}

fn holder(share: f64, basis: u64) -> DepositorRecord {
    DepositorRecord {
        weight: share,
        deposited_u64: basis,
        net_i64: basis as i64,
        mid: [9; 12],
        timestamp_aux: [0x1a, 0x40, 0xf6, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    }
}

#[test]
fn creation_vectors_fee_and_initial_deposit_share_dex_zero() {
    let fixtures =
        include_str!("../../../../research/work-items/RE-010-node115-vault-dispatch/addresses.txt");
    let inputs = [
        ("ABC", "vault test", 200_000_000),
        ("ABC", "vault test", 100_000_000),
        ("aBc", "vault test", 200_000_000),
        (&"a".repeat(50), &"z".repeat(250), 100_000_000),
        ("éé", "zzzzzzzzzz", 100_000_000),
    ];
    assert_eq!(fixtures.lines().count(), inputs.len());
    for (i, ((name, desc, initial), line)) in inputs.into_iter().zip(fixtures.lines()).enumerate() {
        let (mut state, mut accounts, mut ctx) = setup();
        ctx.mode_b9a = if i == 0 { 3 } else { 2 };
        let mut gate = gate!(state, accounts);
        let key = address(&line.split_once(' ').unwrap().1[..40]);
        assert_eq!(
            create(&mut gate, &ctx, name, desc, initial, Some(FEE)),
            Ok(key)
        );
        let row = &gate.accounts.vaults.rows[&key];
        assert_eq!(
            (
                row.leader,
                row.address,
                row.mode,
                row.allow_deposits,
                row.always_close_on_withdraw
            ),
            (USER, key, 0, true, false)
        );
        assert_eq!(row.lockup_seconds, if i == 0 { 86400 } else { 20 });
        assert_eq!(row.entries[&USER].weight, 1.0);
        assert_eq!(row.entries[&USER].deposited_u64, initial);
        assert_eq!(row.entries[&USER].mid, holder(1.0, 0).timestamp_aux);
        let ledger = &gate.accounts.weight_ledger.as_ref().unwrap().accounts;
        assert_eq!(ledger[&USER].base, 200_000_000 - initial as i64);
        assert_eq!(ledger[&key].base, initial as i64);
        assert_eq!(ledger[&RECIPIENT].base, 2_500_000_000);
        assert_eq!(ledger[&REMAINDER].base, 7_500_000_000);
        assert_eq!(gate.accounts.vaults.fee_value, 15_000_000_000);
        let value = initial as i64 * 3 / 20_000;
        assert_eq!(gate.state.user_value[&key], value);
        assert_eq!(gate.state.user_value[&USER], -1_500_000);
        assert_eq!(gate.state.secondary_value[&USER], -1_500_000 - value);
        assert_eq!(
            create(&mut gate, &ctx, name, desc, initial, Some(FEE + 1)),
            Err(Rejected(0x1e))
        );
    }
}

#[test]
fn caller_collision_amount_and_name_order() {
    let (mut state, mut accounts, ctx) = setup();
    let mut gate = gate!(state, accounts);
    let key = address("80b78a445bebcc7d323f24b5bae4a05bc7257ad1");
    gate.accounts.vaults.rows.insert(USER, Vault::default());
    let call = |gate: &mut Admission<'_>, initial, fee| {
        create(gate, &ctx, "ABC", "vault test", initial, fee)
    };
    assert_eq!(
        create(&mut gate, &ctx, &"a".repeat(101), "", LIMIT, None),
        Err(Rejected(0x158))
    );
    assert_eq!(
        call(&mut gate, LIMIT, Some(LIMIT + 1)),
        Err(Overflow(LIMIT))
    );
    assert_eq!(
        call(&mut gate, 1, Some(LIMIT + 1)),
        Err(Overflow(LIMIT + 1))
    );
    assert_eq!(call(&mut gate, 1, None), Err(Rejected(0x18)));
    gate.accounts.vaults.rows.get_mut(&USER).unwrap().mode = 2;
    assert_eq!(call(&mut gate, 1, None), Err(Rejected(0x81)));
    gate.accounts.vaults.rows.clear();
    gate.accounts.vaults.other_dex_users.insert(key);
    assert_eq!(call(&mut gate, 200_000_000, None), Err(Rejected(0x1e)));
    gate.accounts.vaults.other_dex_users.clear();
    gate.accounts
        .rewards
        .spot
        .user_states
        .entry(key)
        .or_default();
    assert_eq!(call(&mut gate, 200_000_000, None), Err(Rejected(0x1e)));
    gate.accounts.rewards.spot.user_states.remove(&key);
    assert_eq!(call(&mut gate, 200_000_001, None), Err(Rejected(0x15a)));
    assert_eq!(call(&mut gate, 200_000_000, None), Err(Rejected(0x15b)));
    assert_eq!(
        call(&mut gate, 200_000_000, Some(FEE - 1)),
        Err(Rejected(0x15b))
    );
    assert_eq!(call(&mut gate, 99_999_999, Some(FEE)), Err(Rejected(1)));
    assert_eq!(
        create(&mut gate, &ctx, "AB", "", 100_000_000, Some(FEE)),
        Err(Rejected(3))
    );
    assert_eq!(
        create(
            &mut gate,
            &ctx,
            "ABC",
            &"d".repeat(251),
            100_000_000,
            Some(FEE)
        ),
        Err(Rejected(0x158))
    );
    let rows = &mut gate.accounts.vaults.rows;
    rows.insert(
        key,
        Vault {
            name: "abc".into(),
            closed: true,
            ..Default::default()
        },
    );
    assert_eq!(call(&mut gate, 200_000_000, Some(FEE)), Err(Rejected(0x1a)));
    gate.accounts.vaults.rows.get_mut(&key).unwrap().name = "def".into();
    assert_eq!(
        call(&mut gate, 200_000_000, Some(FEE)),
        Err(DuplicateVault(key))
    );
    assert_eq!(
        gate.accounts.weight_ledger.as_ref().unwrap().accounts[&USER].base,
        10_200_000_000
    );
    assert_eq!(gate.accounts.vaults.fee_value, 0);
}

#[test]
fn wrapped_transfer_updates_both_windows_and_keeps_writes_on_rejection() {
    let (mut state, mut accounts, mut ctx) = setup();
    let mut gate = gate!(state, accounts);
    ctx.transfer_classes.insert(USER, 4);
    ctx.flag_7b9 = true;
    let raw = request(44, OTHER, LIMIT, true);
    let run = |gate: &mut Admission<'_>, ctx: &HandlerContext| {
        vault_action(gate, ctx, ActionView::inline(&raw))
    };
    assert_eq!(run(&mut gate, &ctx), Err(InvalidReference(0x728)));
    ctx.account_limits = Some(Limits {
        periods_ms: [1000, 0],
        maxima: [0, 1],
    });
    assert_eq!(run(&mut gate, &ctx), Err(InvalidAccountPeriod));
    assert!(gate.accounts.windows.users.is_empty());
    ctx.account_limits.as_mut().unwrap().periods_ms[1] = 2000;
    let Ok(HandlerResult::Forwarded(HandlerArgs::PrepareVault(prepared))) = run(&mut gate, &ctx)
    else {
        panic!()
    };
    assert_eq!(
        (prepared.user, prepared.key, prepared.class),
        (USER, OTHER, 4)
    );
    assert_eq!(gate.accounts.vaults.last_transfer, None);
    assert_eq!(
        gate.after_vault_preparation(prepared, &ctx),
        Err(Overflow(LIMIT))
    );
    assert_eq!(gate.accounts.vaults.last_transfer, ctx.now);
    ctx.now = Moment::new(719_163, 1, 999_999_999);
    assert_eq!(run(&mut gate, &ctx), Err(Rejected(0x186)));
    assert_eq!(
        gate.accounts.windows.users[&USER].windows.map(|w| w.count),
        [1, 2]
    );
    assert_eq!(gate.accounts.windows.users[&USER].accepted, 1);
    gate.accounts.windows.accepted = u64::MAX;
    gate.accounts.windows.users.get_mut(&USER).unwrap().accepted = u64::MAX;
    ctx.now = Moment::new(719_163, 2, 0);
    assert!(matches!(
        run(&mut gate, &ctx),
        Ok(HandlerResult::Forwarded(_))
    ));
    assert_eq!(
        gate.accounts.windows.users[&USER].windows.map(|w| w.count),
        [1, 1]
    );
    assert_eq!(gate.accounts.windows.users[&USER].accepted, u64::MAX);
    assert_eq!(gate.accounts.windows.accepted, u64::MAX);
    assert!(!gate.accounts.windows.users.contains_key(&ALIAS));
    ctx.flag_7b8 = true;
    assert_eq!(run(&mut gate, &ctx), Err(Overflow(LIMIT)));
}

#[test]
fn vault_transfer_clock_is_global_strict_and_written_before_amount_checks() {
    let (mut state, mut accounts, mut ctx) = setup();
    let mut gate = gate!(state, accounts);
    let run = |gate: &mut Admission<'_>, ctx: &HandlerContext, key, amount| {
        vault_action(
            gate,
            ctx,
            ActionView::inline(&request(44, key, amount, true)),
        )
        .map(|_| ())
    };
    ctx.now = Moment::new(719_163, 86_399, 900_000_000);
    gate.accounts.outcomes.split_count = u64::MAX;
    assert_eq!(run(&mut gate, &ctx, OTHER, LIMIT), Err(Overflow(LIMIT)));
    assert_eq!(gate.accounts.outcomes.split_count, u64::MAX - 1);
    let previous = ctx.now;
    ctx.now = Moment::new(719_164, 0, 199_999_999);
    assert_eq!(run(&mut gate, &ctx, ALIAS, 1), Err(Rejected(0x1f)));
    assert_eq!(gate.accounts.vaults.last_transfer, previous);
    ctx.now = Moment::new(719_164, 0, 200_000_000);
    assert_eq!(run(&mut gate, &ctx, ALIAS, 1), Err(UnknownVault(ALIAS)));
    assert_eq!(gate.accounts.vaults.last_transfer, ctx.now);
    ctx.now = Moment::new(95_745_399, 86_399, 999_999_999);
    assert_eq!(run(&mut gate, &ctx, OTHER, 0), Err(UnknownVault(OTHER)));
    assert_eq!(run(&mut gate, &ctx, OTHER, 0), Err(UnknownVault(OTHER)));
}

#[test]
fn parent_budget_and_move_guards_precede_the_share_write() {
    let (mut state, mut accounts, mut ctx) = setup();
    let mut gate = gate!(state, accounts);
    let mut sec = 0;
    let mut deposit = |gate: &mut Admission<'_>, amount| {
        sec += 1;
        ctx.now = Moment::new(719_163, sec, 0);
        let raw = request(44, OTHER, amount, true);
        let result = vault_action(gate, &ctx, ActionView::inline(&raw))?;
        assert_eq!(result, HandlerResult::Success);
        Ok(())
    };
    gate.accounts.vaults.rows.insert(
        USER,
        Vault {
            mode: 2,
            ..Default::default()
        },
    );
    assert_eq!(deposit(&mut gate, 5_000_000), Err(Rejected(0x19)));
    gate.accounts
        .vaults
        .rows
        .get_mut(&USER)
        .unwrap()
        .children
        .insert(OTHER);
    gate.accounts.vaults.child_limit = 5_000_000;
    assert_eq!(deposit(&mut gate, 5_000_001), Err(Rejected(0x20)));
    assert_eq!(deposit(&mut gate, 5_000_000), Err(UnknownVault(OTHER)));
    gate.accounts.vaults.rows.insert(
        OTHER,
        Vault {
            address: OTHER,
            leader: RECIPIENT,
            closed: true,
            ..Default::default()
        },
    );
    assert_eq!(deposit(&mut gate, 1), Err(Rejected(8)));
    gate.accounts.vaults.rows.get_mut(&OTHER).unwrap().closed = false;
    assert_eq!(deposit(&mut gate, 4_999_999), Err(Rejected(0x2a)));
    assert_eq!(deposit(&mut gate, 5_000_000), Err(Rejected(0x17)));
    gate.accounts.vaults.rows.get_mut(&OTHER).unwrap().mode = 1;
    assert_eq!(deposit(&mut gate, 5_000_000), Err(Rejected(0x16)));
    let row = gate.accounts.vaults.rows.get_mut(&OTHER).unwrap();
    row.mode = 0;
    row.allow_deposits = true;
    assert_eq!(deposit(&mut gate, 5_000_000), Err(Rejected(2)));
    gate.accounts
        .vaults
        .rows
        .get_mut(&OTHER)
        .unwrap()
        .entries
        .insert(RECIPIENT, holder(1., 95_000_000));
    gate.accounts
        .weight_ledger
        .as_mut()
        .unwrap()
        .accounts
        .insert(
            OTHER,
            Account {
                base: 95_000_000,
                ..Default::default()
            },
        );
    assert_eq!(gate.accounts.vaults.child_used, 0);
    deposit(&mut gate, 5_000_000).unwrap();
    let entries = &gate.accounts.vaults.rows[&OTHER].entries;
    assert_eq!(entries[&RECIPIENT].weight, 0.95);
    assert_eq!(entries[&RECIPIENT].mid, [9; 12]);
    assert_eq!(entries[&USER].weight, 0.05);
    assert_eq!(entries[&USER].net_i64, 5_000_000);
    assert_eq!(gate.accounts.vaults.child_used, 5_000_000);
    assert_eq!(gate.accounts.vaults.aggregate, 0);
    assert_eq!(gate.state.user_value[&OTHER], 750);
    assert_eq!(gate.state.user_value[&USER], 0);
    assert_eq!(gate.state.secondary_value[&USER], -750);
    assert_eq!(deposit(&mut gate, 5_000_000), Err(Rejected(0x20)));
}

use action_dispatch::vault::{CloseOrder, Equity, RestingOrder, WithdrawalBook};
use node115_quantity_source::Position;

fn withdraw(
    gate: &mut Admission<'_>,
    ctx: &HandlerContext,
    key: Address,
    amount: u64,
) -> Result<Option<Withdrawal>, DispatchError> {
    let raw = request(44, key, amount, false);
    match vault_action(gate, ctx, ActionView::inline(&raw))? {
        HandlerResult::Forwarded(HandlerArgs::VaultWithdrawal(w)) => Ok(Some(w)),
        HandlerResult::Success => Ok(None),
        other => panic!("{other:?}"),
    }
}

#[derive(Default)]
struct Book {
    orders: Vec<RestingOrder>,
    // Cancellation return byte, followed by the new reserve.
    results: VecDeque<(u8, u64)>,
    calls: Vec<u64>,
    finished: bool,
    inserts: Vec<CloseOrder>,
}

impl WithdrawalBook for Book {
    fn orders(&self, _: Address) -> Vec<RestingOrder> {
        self.orders.clone()
    }

    fn cancel(
        &mut self,
        user: Address,
        order: RestingOrder,
        reason: u8,
        ledger: &mut Context,
    ) -> u8 {
        self.calls.push(order.id);
        assert_eq!(reason, 7);
        let (result, reserve) = self.results.pop_front().unwrap();
        ledger.reserves.insert(user, reserve);
        result
    }

    fn finish_cancellations(&mut self, _: &mut Context) {
        assert!(!self.finished);
        self.finished = true;
    }

    fn market(&self, asset: u64) -> ((u64, u64), &[u8]) {
        let bid = if asset == 3 { 0 } else { 2_499_999 };
        ((bid, 2_500_001), &[0, 0, 0, 0, 0, 0, 0])
    }

    fn insert(
        &mut self,
        order: CloseOrder,
        ledger: &mut Context,
        _: &mut BTreeMap<Address, Equity>,
    ) {
        self.inserts.push(order);
        // Later candidates must see the immutable position and oracle snapshots.
        ledger.oracles.fill(0);
        ledger
            .accounts
            .get_mut(&order.user)
            .unwrap()
            .positions
            .clear();
    }
}

#[test]
fn withdrawal_expiry_full_amount_and_the_live_close_flag() {
    let (mut state, mut accounts, mut ctx) = setup();
    let mut gate = gate!(state, accounts);
    let key = create(&mut gate, &ctx, "ABC", "vault test", 200_000_000, Some(FEE)).unwrap();
    ctx.now = Moment::new(719_163, 19, 700_000_000);
    assert_eq!(withdraw(&mut gate, &ctx, key, 0), Err(Rejected(0xc)));
    ctx.now = Moment::new(719_163, 20, 0);
    assert_eq!(
        withdraw(&mut gate, &ctx, key, 100_000_001),
        Err(Rejected(0xd))
    );
    gate.accounts
        .vaults
        .rows
        .get_mut(&key)
        .unwrap()
        .always_close_on_withdraw = true;
    ctx.now = Moment::new(719_163, 21, 0);
    let w = withdraw(&mut gate, &ctx, key, 0).unwrap().unwrap();
    assert_eq!(
        (w.key(), w.taken(), w.ratio(), w.close_ratio()),
        (key, 100_000_000, 0.5, Some(0.5))
    );
    assert_eq!(
        gate.accounts.weight_ledger.as_ref().unwrap().accounts[&key].base,
        200_000_000
    );
    let mut book = Book::default();
    gate.finish_vault_withdrawal(w, &mut book).unwrap();
    assert!(!book.finished);
    assert!(book.inserts.is_empty());
    let ledger = gate.accounts.weight_ledger.as_ref().unwrap();
    assert_eq!(ledger.accounts[&key].base, 100_000_000);
    assert_eq!(ledger.accounts[&USER].base, 100_000_000);
    let row = &gate.accounts.vaults.rows[&key].entries[&USER];
    assert_eq!(
        (row.weight, row.deposited_u64, row.net_i64),
        (1.0, 100_000_000, 100_000_000)
    );
    assert_eq!(gate.state.user_value[&key], 15_000);
    assert_eq!(gate.state.secondary_value[&key], 15_000);
    assert_eq!(gate.state.secondary_value[&USER], -1_515_000);
}

#[test]
fn withdrawal_liquid_split_pays_commission_and_preserves_the_deposit_clock() {
    let (mut state, mut accounts, mut ctx) = setup();
    let mut gate = gate!(state, accounts);
    let key = create(&mut gate, &ctx, "ABC", "vault test", 200_000_000, Some(FEE)).unwrap();
    let vault = gate.accounts.vaults.rows.get_mut(&key).unwrap();
    vault.leader = OTHER;
    let old = vault.entries[&USER].clone();
    vault.entries.insert(
        OTHER,
        DepositorRecord {
            weight: 0.75,
            deposited_u64: 150_000_000,
            net_i64: 150_000_000,
            ..old.clone()
        },
    );
    vault.entries.insert(
        USER,
        DepositorRecord {
            weight: 0.25,
            deposited_u64: 40_000_000,
            net_i64: 40_000_000,
            ..old.clone()
        },
    );
    ctx.now = Moment::new(719_163, 20, 0);
    assert_eq!(withdraw(&mut gate, &ctx, key, 50_000_000), Ok(None));
    let ledger = gate.accounts.weight_ledger.as_ref().unwrap();
    assert_eq!(ledger.accounts[&key].base, 150_000_000);
    assert_eq!(ledger.accounts[&USER].base, 49_000_000);
    assert_eq!(ledger.accounts[&OTHER].base, 1_000_000);
    let entries = &gate.accounts.vaults.rows[&key].entries;
    assert_eq!(entries[&OTHER].weight, 1.0);
    assert_eq!(entries[&USER].weight, 0.0);
    assert_eq!(entries[&USER].deposited_u64, 0);
    assert_eq!(entries[&USER].net_i64, -9_000_000);
    assert_eq!(entries[&USER].timestamp_aux, old.timestamp_aux);
    assert_eq!(gate.accounts.vaults.aggregate, 0);
    assert_eq!(gate.state.user_value[&key], 30_000 - 7_350);
    assert_eq!(gate.state.secondary_value[&USER], -1_530_000 + 7_350);
    assert!(!gate.state.user_value.contains_key(&OTHER));
}

fn position(key: u64, size: i64) -> Position {
    Position {
        key,
        size,
        divisor: 1,
        tag: 1,
    }
}

#[test]
fn withdrawal_cancels_stably_and_counts_only_successful_reserve_rechecks() {
    let (mut state, mut accounts, mut ctx) = setup();
    let mut gate = gate!(state, accounts);
    let key = create(&mut gate, &ctx, "ABC", "vault test", 200_000_000, Some(FEE)).unwrap();
    let ledger = gate.accounts.weight_ledger.as_mut().unwrap();
    ledger.reserves.insert(key, 199_999_999);
    ledger
        .accounts
        .get_mut(&key)
        .unwrap()
        .positions
        .push(position(0, 4));
    ctx.now = Moment::new(719_163, 23, 0);
    let pending = withdraw(&mut gate, &ctx, key, 20_000_000).unwrap().unwrap();
    assert_eq!(pending.close_ratio(), Some(0.2));
    assert_eq!(pending.ratio(), 0.1);
    let order = |id, price, size, sell| RestingOrder {
        price,
        asset: 0,
        size,
        id,
        sell,
    };
    let mut book = Book {
        orders: vec![
            order(1, 1, 4, true), // Reduces the long.
            order(2, 3, 3, false),
            order(3, u64::MAX, 2, false),
            order(4, 1, 9, true), // Too large to reduce.
            order(5, 1, 6, false),
            order(6, i64::MAX as u64, 1, false),
        ],
        results: [(2, 210_000_000), (2, 180_000_001), (1, 0), (2, 180_000_000)].into(),
        ..Default::default()
    };
    gate.finish_vault_withdrawal(pending, &mut book).unwrap();
    assert_eq!(book.calls, [3, 6, 5, 2]);
    assert!(book.finished);
    assert!(book.inserts.is_empty());
    let ledger = gate.accounts.weight_ledger.as_ref().unwrap();
    assert_eq!(ledger.accounts[&key].base, 180_000_000);
    assert_eq!(ledger.accounts[&USER].base, 20_000_000);
}

#[test]
fn withdrawal_closing_snapshot_checks_notional_midpoint_and_whole_sell_tick() {
    let (mut state, mut accounts, mut ctx) = setup();
    let mut gate = gate!(state, accounts);
    let key = create(&mut gate, &ctx, "ABC", "vault test", 200_000_000, Some(FEE)).unwrap();
    let ledger = gate.accounts.weight_ledger.as_mut().unwrap();
    ledger.accounts.get_mut(&key).unwrap().positions = vec![
        position(0, 9),
        position(1, -16),
        position(2, 2),
        position(3, 30),
        position(4, 1),
        position(5, -6),
    ];
    ledger.oracles = vec![2_500_000, 1_250_000, 9_999_999, 1_000_000, 3, i64::MAX];
    gate.accounts
        .vaults
        .rows
        .get_mut(&key)
        .unwrap()
        .always_close_on_withdraw = true;
    ctx.now = Moment::new(719_163, 20, 999_999_999);
    let pending = withdraw(&mut gate, &ctx, key, 100_000_000)
        .unwrap()
        .unwrap();
    let mut book = Book::default();
    gate.finish_vault_withdrawal(pending, &mut book).unwrap();
    let order = |asset, size, side, limit| CloseOrder {
        asset,
        size,
        side,
        limit,
        kind: 6,
        source: 1,
        user: key,
        timestamp_ms: 20_999,
    };
    assert_eq!(
        book.inserts,
        [
            order(0, 4, 1, 2_425_100),
            order(1, 8, 0, 2_575_000),
            order(5, 3, 0, 2_575_000),
        ]
    );
    assert_eq!(
        gate.accounts.weight_ledger.as_ref().unwrap().accounts[&key].base,
        100_000_000
    );
}

#[test]
fn withdrawal_unfilled_shortfall_scales_the_payment_and_the_basis() {
    let (mut state, mut accounts, mut ctx) = setup();
    let mut gate = gate!(state, accounts);
    let key = create(&mut gate, &ctx, "ABC", "vault test", 200_000_000, Some(FEE)).unwrap();
    gate.accounts
        .weight_ledger
        .as_mut()
        .unwrap()
        .reserves
        .insert(key, 175_000_000);
    ctx.now = Moment::new(719_163, 20, 0);
    let pending = withdraw(&mut gate, &ctx, key, 100_000_000)
        .unwrap()
        .unwrap();
    let mut book = Book::default();
    gate.finish_vault_withdrawal(pending, &mut book).unwrap();
    assert!(book.finished);
    let ledger = gate.accounts.weight_ledger.as_ref().unwrap();
    assert_eq!(ledger.accounts[&key].base, 175_000_000);
    assert_eq!(ledger.accounts[&USER].base, 25_000_000);
    let entry = &gate.accounts.vaults.rows[&key].entries[&USER];
    assert_eq!(entry.deposited_u64, 175_000_000);
    assert_eq!(entry.net_i64, 175_000_000);
    assert_eq!(entry.weight, 1.0);
}

#[test]
fn distribution_checks_balance_before_minimum_and_zero_means_close_all() {
    let (mut state, mut accounts, ctx) = setup();
    let mut gate = gate!(state, accounts);
    assert_eq!(
        distribute(&mut gate, &ctx, OTHER, LIMIT),
        Err(Overflow(LIMIT))
    );
    assert_eq!(
        distribute(&mut gate, &ctx, OTHER, 0),
        Err(UnknownVault(OTHER))
    );
    gate.accounts.vaults.rows.insert(
        OTHER,
        Vault {
            address: OTHER,
            leader: ALIAS,
            closed: true,
            ..Default::default()
        },
    );
    assert_eq!(distribute(&mut gate, &ctx, OTHER, 1), Err(Rejected(8)));
    gate.accounts.vaults.rows.get_mut(&OTHER).unwrap().closed = false;
    assert_eq!(distribute(&mut gate, &ctx, OTHER, 1), Err(Rejected(0x11)));
    gate.accounts.vaults.rows.remove(&OTHER);
    let key = create(&mut gate, &ctx, "ABC", "vault test", 200_000_000, Some(FEE)).unwrap();
    gate.accounts
        .weight_ledger
        .as_mut()
        .unwrap()
        .reserves
        .insert(key, 200_000_000);
    assert_eq!(distribute(&mut gate, &ctx, key, 1), Err(Rejected(0x12)));
    assert_eq!(distribute(&mut gate, &ctx, key, 0), Err(Rejected(0x14)));
    gate.accounts
        .weight_ledger
        .as_mut()
        .unwrap()
        .reserves
        .clear();
    assert_eq!(
        distribute(&mut gate, &ctx, key, 9_999_999),
        Err(Rejected(0x13))
    );
    assert_eq!(
        distribute(&mut gate, &ctx, key, 100_000_001),
        Err(Rejected(0x12))
    );
    distribute(&mut gate, &ctx, key, 100_000_000).unwrap();
    assert_eq!(
        gate.accounts.vaults.rows[&key].entries[&USER].deposited_u64,
        100_000_000
    );
    assert!(!gate.accounts.vaults.rows[&key].closed);
    distribute(&mut gate, &ctx, key, 0).unwrap();
    let row = &gate.accounts.vaults.rows[&key];
    assert!(row.closed);
    assert_eq!(row.entries[&USER].net_i64, 0);
    let ledger = &gate.accounts.weight_ledger.as_ref().unwrap().accounts;
    assert_eq!((ledger[&key].base, ledger[&USER].base), (0, 200_000_000));
    assert_eq!(gate.state.user_value[&key], 0);
    assert_eq!(gate.state.secondary_value[&USER], -1_500_000);
    assert_eq!(distribute(&mut gate, &ctx, key, 0), Err(Rejected(8)));
}

#[test]
fn distribution_residual_and_commission_take_distinct_paths() {
    let (mut state, mut accounts, ctx) = setup();
    let mut gate = gate!(state, accounts);
    let key = create(&mut gate, &ctx, "ABC", "vault test", 200_000_000, Some(FEE)).unwrap();
    let row = gate.accounts.vaults.rows.get_mut(&key).unwrap();
    row.entries.insert(USER, holder(0.5, 100_000_000));
    row.entries.insert(OTHER, holder(0.5, 0));
    gate.accounts
        .weight_ledger
        .as_mut()
        .unwrap()
        .accounts
        .get_mut(&key)
        .unwrap()
        .base = 400_000_000;
    // 20,000,001 / 2 floors to 10,000,000 twice. A 5,000,000 basis
    // reduction on one row leaves commission of 500,000 + 1,000,000.
    distribute(&mut gate, &ctx, key, 20_000_001).unwrap();
    let ledger = &gate.accounts.weight_ledger.as_ref().unwrap().accounts;
    assert_eq!(ledger[&key].base, 380_000_000);
    assert_eq!(ledger[&USER].base, 11_000_000);
    assert_eq!(ledger[&OTHER].base, 9_000_000);
    assert_eq!(gate.accounts.vaults.aggregate, 0);
    assert_eq!(gate.state.user_value[&OTHER], 0);
    assert_eq!(gate.state.secondary_value[&OTHER], 1350);
    let row = gate.accounts.vaults.rows.get_mut(&key).unwrap();
    assert_eq!(row.entries[&USER].deposited_u64, 95_000_000);
    assert_eq!(row.entries[&OTHER].net_i64, -9_000_000);
    // Out-of-domain sum above one exercises the opposite sign and the
    // independent leader-quantity guard at 0x44aa8bb.
    row.entries.insert(USER, holder(0.5, 0));
    row.entries.insert(OTHER, holder(0.75, 0));
    row.commission = 0.0;
    distribute(&mut gate, &ctx, key, 20_000_000).unwrap();
    let ledger = &gate.accounts.weight_ledger.as_ref().unwrap().accounts;
    assert_eq!(ledger[&USER].base, 16_000_000);
    assert_eq!(ledger[&OTHER].base, 24_000_000);
    assert_eq!(ledger[&key].base, 360_000_000);
    // The paid 5M shortfall also reduces the leader's stored net deposit.
    let entries = &gate.accounts.vaults.rows[&key].entries;
    assert_eq!(entries[&USER].net_i64, -15_000_000);
    assert_eq!(entries[&OTHER].net_i64, -15_000_000);
    assert_eq!(gate.accounts.vaults.aggregate, 0);
}

#[test]
fn distribution_only_charges_a_paid_shortfall_to_leader_net() {
    // Synthetic overweight rows exercise the settlement boundary. After
    // crediting 10M to the leader the shortfall is exactly 15M.
    for (initial, net, expected_net, remaining, aggregate) in [
        (4_999_999, 0, -10_000_000, 14_999_999, 15_000_000),
        (5_000_000, 0, -25_000_000, 0, 0),
        (5_000_001, i64::MIN + 12_000_000, i64::MIN, 1, 0),
    ] {
        let (mut state, mut accounts, ctx) = setup();
        let mut gate = gate!(state, accounts);
        let key = create(&mut gate, &ctx, "ABC", "vault test", 200_000_000, Some(FEE)).unwrap();
        let row = gate.accounts.vaults.rows.get_mut(&key).unwrap();
        row.entries.insert(USER, holder(0.5, 0));
        row.entries.get_mut(&USER).unwrap().net_i64 = net;
        row.entries.insert(OTHER, holder(1.25, 0));
        row.commission = 0.0;
        let ledger = &mut gate.accounts.weight_ledger.as_mut().unwrap().accounts;
        ledger.get_mut(&key).unwrap().base = 400_000_000;
        ledger.get_mut(&USER).unwrap().base = initial;
        distribute(&mut gate, &ctx, key, 20_000_000).unwrap();
        let entries = &gate.accounts.vaults.rows[&key].entries;
        assert_eq!(entries[&USER].net_i64, expected_net);
        assert_eq!(entries[&OTHER].net_i64, -25_000_000);
        let ledger = &gate.accounts.weight_ledger.as_ref().unwrap().accounts;
        assert_eq!(ledger[&USER].base, remaining);
        assert_eq!(gate.accounts.vaults.aggregate, aggregate);
    }
}

#[test]
fn distribution_returns_the_rounding_remainder_at_the_delta_map_cutoff() {
    // RE-010-i3925-vaults-parent-settlement/delta_tree.json. Each group
    // includes the leader. The vault is the extra key in the delta map.
    for (count, credit, vault_delta) in [
        (62u8, 161_290, -9_999_980),
        (63, 158_730, -9_999_990),
        (64, 156_250, -10_000_000),
    ] {
        let (mut state, mut accounts, ctx) = setup();
        let mut gate = gate!(state, accounts);
        let key = create(&mut gate, &ctx, "ABC", "vault test", 200_000_000, Some(FEE)).unwrap();
        let row = gate.accounts.vaults.rows.get_mut(&key).unwrap();
        row.commission = 0.0;
        row.entries.clear();
        let users: Vec<_> = std::iter::once(USER)
            .chain((1..count).map(|i| {
                let mut address = [0u8; 20];
                address[19] = i;
                address
            }))
            .collect();
        for &user in &users {
            row.entries.insert(user, holder(1.0 / f64::from(count), 0));
        }
        // Satisfy the outer leader reserve gate. The FDE probe supplies
        // that gate directly. Zero basis makes the equity scale immaterial.
        let ledger = &mut gate.accounts.weight_ledger.as_mut().unwrap().accounts;
        ledger.get_mut(&key).unwrap().base = 10_000_000_000;
        distribute(&mut gate, &ctx, key, 10_000_001).unwrap();
        let ledger = &gate.accounts.weight_ledger.as_ref().unwrap().accounts;
        assert_eq!(ledger[&key].base, 10_000_000_000 + vault_delta);
        let entries = &gate.accounts.vaults.rows[&key].entries;
        for user in users {
            assert_eq!(ledger[&user].base, credit);
            assert_eq!(entries[&user].net_i64, -credit);
        }
        assert_eq!(gate.accounts.vaults.aggregate, 0);
    }
}

#[test]
fn distribution_settles_the_leader_after_commission_at_map_promotion() {
    // RE-010-i3925-vaults-parent-settlement/commission.log. Each follower
    // contributes a commission to the leader's balance, never to their net.
    // Synthetic weights totalling 5/4 force a shortfall on both map forms.
    for (count, available, credit, fee, leader_delta, leader_net, aggregate) in [
        (63u8, 2_499_954, 173_611, 24_801, 1_736_074, -173_611, 2_499_955),
        (63, 2_499_955, 173_611, 24_801, -763_881, -2_673_566, 0),
        (64, 2_499_966, 170_898, 24_414, 1_733_394, -170_898, 2_499_967),
        (64, 2_499_967, 170_898, 24_414, -766_573, -2_670_865, 0),
    ] {
        let (mut state, mut accounts, ctx) = setup();
        let mut gate = gate!(state, accounts);
        let key = create(&mut gate, &ctx, "ABC", "vault test", 200_000_000, Some(FEE)).unwrap();
        let row = gate.accounts.vaults.rows.get_mut(&key).unwrap();
        row.commission = 0.125;
        row.entries.clear();
        let share = 1.25 / f64::from(count);
        row.entries.insert(USER, holder(share, 0));
        for i in 1..count {
            let mut user = [0u8; 20];
            user[19] = i;
            row.entries.insert(user, holder(share, 0));
        }
        let initial = available - credit - fee * i64::from(count);
        let ledger = &mut gate.accounts.weight_ledger.as_mut().unwrap().accounts;
        ledger.get_mut(&key).unwrap().base = 10_000_000_000;
        ledger.get_mut(&USER).unwrap().base = initial;
        distribute(&mut gate, &ctx, key, 10_000_001).unwrap();
        let ledger = &gate.accounts.weight_ledger.as_ref().unwrap().accounts;
        assert_eq!(ledger[&key].base, 9_989_999_999);
        assert_eq!(ledger[&USER].base, initial + leader_delta);
        let entries = &gate.accounts.vaults.rows[&key].entries;
        assert_eq!(entries[&USER].net_i64, leader_net);
        for (user, entry) in entries {
            if user != &USER {
                assert_eq!(entry.net_i64, -credit);
                assert_eq!(ledger[user].base, credit);
            }
        }
        assert_eq!(gate.accounts.vaults.aggregate, aggregate);
    }
}

#[test]
fn distribution_saturates_before_the_last_credit_and_debit() {
    // RE-010-i3925-vaults-parent-settlement/limits.log uses deliberately
    // oversized commission or weights to isolate the checked additions.
    for headroom in [Some(10_000_001), Some(10_000_000), Some(9_999_999), None] {
        let (mut state, mut accounts, ctx) = setup();
        let mut gate = gate!(state, accounts);
        let key = create(&mut gate, &ctx, "ABC", "vault test", 200_000_000, Some(FEE)).unwrap();
        let row = gate.accounts.vaults.rows.get_mut(&key).unwrap();
        let mut first = [0; 20];
        first[19] = 1;
        let mut second = [0; 20];
        second[19] = 2;
        row.entries.clear();
        if let Some(space) = headroom {
            row.commission = 2.0;
            row.entries.insert(first, holder(0.5, 0));
            row.entries.insert(USER, holder(0.5, 0));
            gate.accounts.vaults.aggregate = i64::MAX - space;
        } else {
            row.commission = 0.125;
            for user in [first, second, USER] {
                row.entries.insert(user, holder(1e14, 0));
            }
        }
        let ledger = &mut gate.accounts.weight_ledger.as_mut().unwrap().accounts;
        ledger.get_mut(&key).unwrap().base = 10_000_000_000;
        ledger.get_mut(&USER).unwrap().base = 0;
        gate.state.secondary_value.clear();
        distribute(&mut gate, &ctx, key, 10_000_001).unwrap();
        let ledger = &gate.accounts.weight_ledger.as_ref().unwrap().accounts;
        let entries = &gate.accounts.vaults.rows[&key].entries;
        if let Some(space) = headroom {
            assert_eq!(
                gate.accounts.vaults.aggregate,
                i64::MAX - (space - 10_000_000).max(0)
            );
            assert_eq!(ledger[&key].base, 9_990_000_000);
            // Signed changes are recorded even when a negative payout
            // transfers no cash. Price is 1.5 and totals are divided by 10,000.
            assert_eq!(gate.state.secondary_value[&first], -750);
            assert_eq!(gate.state.secondary_value[&USER], 2_250);
            assert!(entries.values().all(|entry| entry.net_i64 == 5_000_000));
        } else {
            assert_eq!(gate.accounts.vaults.aggregate, 10_000_001);
            assert_eq!(ledger[&key].base, 9_989_999_999);
            assert_eq!(ledger[&USER].base, 10_000_001);
            assert_eq!(gate.state.secondary_value[&USER], 1_500);
            assert_eq!(entries[&USER].net_i64, i64::MIN);
            for user in [first, second] {
                assert_eq!(ledger[&user].base, 8_070_450_532_247_928_831);
                assert_eq!(entries[&user].net_i64, -ledger[&user].base);
            }
        }
    }
}

#[path = "vault/netting.rs"]
mod netting;
