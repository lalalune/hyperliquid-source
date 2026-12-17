//! Replays the decision table interpreted from node #115 (`0x2c77640` register arm
//! and wrapper `0x2c6bad0`) through `exchange::validator_register`, cross-checks
//! the merged front end of `node115-staking`, and composes the real staking
//! models into the self-delegation ledger mutation.

use std::collections::BTreeSet;

use exchange::validator_register::{
    register_validator, self_delegate, DelegationCall, RegisterOutcome, RegisterRequest,
    RegisterStaking, SelfDelegation, StakingModels, INITIAL_WEI_BOUND,
};
use exchange::Address;
use node115_staking::{
    add_secs_saturating, ActiveValidatorStake, DelegationMode, DelegationState, EpochMinStake,
    JailingTime, StakingChain, ValidatorDelegationInfo, ValidatorLifecycleState,
    ValidatorProfileInput,
};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-010-node115-validator-register-self-delegation/vectors.tsv"
);
const USER: Address = [
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
    0x41, 0x42, 0x43, 0x44,
];
const USER2: Address = [
    0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70,
    0x71, 0x72, 0x73, 0x74,
];
// The 12 bytes the interpreter placed at Exchange+0x60.
const NOW: JailingTime = JailingTime::new(0x4d2c, 0x5265, 0x1dcd_6500);

struct Row<'a> {
    scenario: &'a str,
    route: &'a str,
    allowlist: &'a str,
    chain: StakingChain,
    min_self: u64,
    native: u32,
    wei: u64,
    disable: bool,
    balance: u64,
    register: u16,
    delegate: u16,
    wrapper: &'a str,
    out_tag: u16,
    out_written: &'a str,
    out_word8: &'a str,
    out_record: &'a str,
    events: Vec<&'a str>,
}

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap()
}

fn rows() -> Vec<Row<'static>> {
    let mut lines = VECTORS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "scenario\troute\tallowlist\tchain\tmin_self\tnative\twei\tdisable\tbalance\tregister\t\
         delegate\twrapper\tout_tag\tout_written\tout_word8\tout_record\tevents"
    );
    lines
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 17, "{line}");
            Row {
                scenario: f[0],
                route: f[1],
                allowlist: f[2],
                chain: match f[3] {
                    "0" => StakingChain::Local,
                    "1" => StakingChain::Sandbox,
                    "2" => StakingChain::Testnet,
                    "3" => StakingChain::Mainnet,
                    other => panic!("chain {other}"),
                },
                min_self: f[4].parse().unwrap(),
                native: hex(f[5]) as u32,
                wei: f[6].parse().unwrap(),
                disable: f[7] == "1",
                balance: f[8].parse().unwrap(),
                register: hex(f[9]) as u16,
                delegate: hex(f[10]) as u16,
                wrapper: f[11],
                out_tag: hex(f[12]) as u16,
                out_written: f[13],
                out_word8: f[14],
                out_record: f[15],
                // Pre-built 0x10a drops and the comparisons inside the address
                // set carry no state; everything else must be reproduced.
                events: f[16]
                    .split(';')
                    .filter(|e| *e != "-" && *e != "drop10a" && !e.starts_with("cmp*"))
                    .collect(),
            }
        })
        .collect()
}

fn allowlist(shape: &str) -> BTreeSet<Address> {
    let (low, high) = ([0x10; 20], [0x70; 20]);
    match shape {
        "open" | "null" => BTreeSet::new(),
        "leaf_hit" | "deep_hit" => [low, USER, high, [0x05; 20]].into_iter().collect(),
        "leaf_miss" | "deep_miss" => [low, high, [0x7f; 20]].into_iter().collect(),
        other => panic!("allowlist {other}"),
    }
}

fn who(address: &Address) -> &'static str {
    match *address {
        USER => "user",
        USER2 => "user2",
        _ => "other",
    }
}

/// Answers each staking call as the interpreter's stub did and records it.
struct Stub {
    balance: u64,
    register: u16,
    delegate: u16,
    /// Corruption control: added to the recorded mode word.
    shift_mode: u64,
    events: Vec<String>,
}

impl RegisterStaking for Stub {
    fn available_balance(&mut self, user: &Address) -> u64 {
        self.events.push(
            if *user == USER {
                "balance"
            } else {
                "balance!args"
            }
            .into(),
        );
        self.balance
    }

    fn register(&mut self, request: &RegisterRequest) -> Result<(), u16> {
        let ok = request.user == USER && request.now == NOW;
        self.events
            .push(if ok { "register" } else { "register!args" }.into());
        if self.register == 0x1a2 {
            Ok(())
        } else {
            Err(self.register)
        }
    }

    fn delegate(&mut self, call: &DelegationCall) -> Result<(), u16> {
        self.events.push(format!(
            "delegate:{}:{}:{}:{}:{}:{}:{}",
            call.mode.wrapping_sub(self.shift_mode),
            call.flag,
            call.amount,
            who(&call.from),
            who(&call.to),
            call.chain as u8,
            if call.now == NOW { "ok" } else { "bad" }
        ));
        if self.delegate == 0x1a2 {
            Ok(())
        } else {
            Err(self.delegate)
        }
    }
}

type Owner<'f> = &'f dyn Fn(&mut Stub, &BTreeSet<Address>, &RegisterRequest) -> RegisterOutcome;

/// Replays every row and returns the scenarios whose observation differs.
fn replay(owner: Owner, shift_mode: u64) -> Vec<&'static str> {
    replay_rows(&rows(), owner, shift_mode)
}

fn replay_rows(rows: &[Row<'static>], owner: Owner, shift_mode: u64) -> Vec<&'static str> {
    assert_eq!(rows.len(), 41);
    let mut differing = Vec::new();
    for row in rows {
        let mut stub = Stub {
            balance: row.balance,
            register: row.register,
            delegate: row.delegate,
            shift_mode,
            events: Vec::new(),
        };
        let delegated = |stub: &Stub| stub.events.iter().any(|e| e.starts_with("delegate:"));
        if row.route == "wrapper" {
            let result = self_delegate(&mut stub, row.native, row.chain, NOW, USER, USER2, row.wei);
            let tag = result.err().unwrap_or(0x1a2);
            let record = if result.is_err() && delegated(&stub) {
                "delegate"
            } else {
                "-"
            };
            if tag != row.out_tag || record != row.out_record || stub.events != row.events {
                differing.push(row.scenario);
            }
            continue;
        }
        assert_eq!(row.route, "owner");
        let request = RegisterRequest {
            permissionless: row.allowlist == "open",
            chain: row.chain,
            self_delegation_requirement: row.min_self,
            native_token_tag: row.native,
            now: NOW,
            user: USER,
            disable_delegations: row.disable,
            initial_wei: row.wei,
        };
        let outcome = owner(&mut stub, &allowlist(row.allowlist), &request);
        let reached_callee = delegated(&stub);
        let registered_error = matches!(outcome, RegisterOutcome::Rejected(_))
            && stub.events.last().map(String::as_str) == Some("register");
        let (written, record, word8) = match outcome {
            RegisterOutcome::InvalidAmount(amount) => ("0-1,8-15", "-", format!("{amount:#x}")),
            _ if registered_error => ("0-111", "register", row.out_word8.to_string()),
            _ => ("0-1", "-", "-".to_string()),
        };
        let entered = matches!(
            outcome,
            RegisterOutcome::Registered(SelfDelegation::Applied | SelfDelegation::Discarded(_))
        );
        // The owner drops the failed wrapper's record at 0x2c77b7e: the
        // callee's own record, or the wrapper's tag-only 0x10a refusal.
        if let RegisterOutcome::Registered(SelfDelegation::Discarded(tag)) = outcome {
            let origin = if reached_callee {
                "delegate"
            } else {
                "wrapper"
            };
            stub.events.push(format!("discard:{tag:#x}:{origin}"));
        }
        if outcome.native_tag() != row.out_tag
            || written != row.out_written
            || record != row.out_record
            || word8 != row.out_word8
            || (if entered { "yes" } else { "no" }) != row.wrapper
            || stub.events != row.events
        {
            differing.push(row.scenario);
        }
    }
    differing
}

#[test]
fn replays_every_interpreted_row() {
    assert_eq!(replay(&register_validator::<Stub>, 0), Vec::<&str>::new());
}

/// Front-end checks of the register arm, in the order of the owner's branches
/// `0x2c77695`, `0x2c77890`, `0x2c778ac`, `0x2c778c8`, `0x2c77978`, `0x2c7799f`
/// and `0x2c779d5`.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Check {
    Allowlist,
    Chain,
    Bound,
    Disabled,
    Native,
    BelowMin,
    Balance,
}

const TARGET_ORDER: [Check; 7] = [
    Check::Allowlist,
    Check::Chain,
    Check::Bound,
    Check::Disabled,
    Check::Native,
    Check::BelowMin,
    Check::Balance,
];

/// The row whose two failing conditions are the checks at positions `i` and
/// `i + 1` of `TARGET_ORDER`.
const PAIR_ROWS: [&str; 6] = [
    "allowlist_miss_chain_local",
    "chain_local_wei_bound",
    "wei_bound_disabled",
    "disabled_native_missing",
    "native_missing_below_min",
    "below_min_balance_short",
];

/// Readings of the native-token tag `Exchange+0x80` the front end could make;
/// the first is `cmpb $0x0, 0x80(%rsi)` at `0x2c77978`.
type NativeTest = (&'static str, fn(u32) -> bool);

const NATIVE_TESTS: [NativeTest; 4] = [
    ("low byte == 0", |tag| tag as u8 == 0),
    ("32 bits == 0", |tag| tag == 0),
    ("low byte != 1", |tag| tag as u8 != 1),
    ("32 bits != 1", |tag| tag != 1),
];

/// An owner with the front-end checks in `order` and the given native-tag
/// reading, followed by the module's registration and wrapper.
fn variant(
    order: [Check; 7],
    native_missing: fn(u32) -> bool,
) -> impl Fn(&mut Stub, &BTreeSet<Address>, &RegisterRequest) -> RegisterOutcome {
    move |s, allowed, r| {
        let wei = r.initial_wei;
        let gate = wei | r.self_delegation_requirement != 0;
        for check in order {
            let refused = match check {
                Check::Allowlist => !r.permissionless && !allowed.contains(&r.user),
                Check::Chain => r.chain == StakingChain::Local,
                Check::Bound => wei >= INITIAL_WEI_BOUND,
                Check::Disabled => gate && r.disable_delegations,
                Check::Native => gate && native_missing(r.native_token_tag),
                Check::BelowMin => gate && wei < r.self_delegation_requirement,
                Check::Balance => gate && s.available_balance(&r.user) < wei,
            };
            if refused {
                return match check {
                    Check::Allowlist => RegisterOutcome::Rejected(0x98),
                    Check::Chain => RegisterOutcome::Rejected(0x92),
                    Check::Bound => RegisterOutcome::InvalidAmount(wei),
                    Check::Disabled => RegisterOutcome::Rejected(0x10c),
                    Check::Native => RegisterOutcome::Rejected(0x10a),
                    Check::BelowMin => RegisterOutcome::Rejected(0x145),
                    Check::Balance => RegisterOutcome::Rejected(0x10b),
                };
            }
        }
        if let Err(tag) = s.register(r) {
            return RegisterOutcome::Rejected(tag);
        }
        if wei == 0 {
            return RegisterOutcome::Registered(SelfDelegation::NotAttempted);
        }
        match self_delegate(s, r.native_token_tag, r.chain, r.now, r.user, r.user, wei) {
            Ok(()) => RegisterOutcome::Registered(SelfDelegation::Applied),
            Err(tag) => RegisterOutcome::Registered(SelfDelegation::Discarded(tag)),
        }
    }
}

fn permutations(items: [Check; 7]) -> Vec<[Check; 7]> {
    fn walk(k: usize, items: &mut [Check; 7], out: &mut Vec<[Check; 7]>) {
        if k == items.len() {
            out.push(*items);
            return;
        }
        for i in k..items.len() {
            items.swap(k, i);
            walk(k + 1, items, out);
            items.swap(k, i);
        }
    }
    let (mut items, mut out) = (items, Vec::new());
    walk(0, &mut items, &mut out);
    out
}

#[test]
fn the_table_fixes_the_front_end_order_and_the_native_byte_test() {
    let rows = rows();
    // Every adjacent pair swapped is caught on its two-fault row.
    for (i, pair_row) in PAIR_ROWS.iter().enumerate() {
        let mut order = TARGET_ORDER;
        order.swap(i, i + 1);
        let differing = replay_rows(&rows, &variant(order, NATIVE_TESTS[0].1), 0);
        assert!(differing.contains(pair_row), "{order:?}: {differing:?}");
    }
    let native =
        |index: usize| replay_rows(&rows, &variant(TARGET_ORDER, NATIVE_TESTS[index].1), 0);
    assert_eq!(native(0), Vec::<&str>::new());
    assert_eq!(native(1), ["owner_native_0x100"]);
    assert_eq!(native(2), ["owner_native_2"]);
    assert_eq!(native(3), ["owner_native_2", "owner_native_0x101"]);
    // Of all 5040 orders and four readings, only the owner's reproduces the table.
    let orders = permutations(TARGET_ORDER);
    assert_eq!(orders.len(), 5040);
    let mut matching = Vec::new();
    for order in &orders {
        for (name, test) in NATIVE_TESTS {
            if replay_rows(&rows, &variant(*order, test), 0).is_empty() {
                matching.push((*order, name));
            }
        }
    }
    assert_eq!(matching, [(TARGET_ORDER, "low byte == 0")]);
}

#[test]
fn wrong_models_are_rejected_by_the_table() {
    // Propagating the wrapper failure instead of dropping it.
    fn propagate(s: &mut Stub, a: &BTreeSet<Address>, r: &RegisterRequest) -> RegisterOutcome {
        match register_validator(s, a, r) {
            RegisterOutcome::Registered(SelfDelegation::Discarded(tag)) => {
                RegisterOutcome::Rejected(tag)
            }
            other => other,
        }
    }
    // Calling the wrapper for a zero initial amount as well.
    fn zero_too(s: &mut Stub, a: &BTreeSet<Address>, r: &RegisterRequest) -> RegisterOutcome {
        let outcome = register_validator(s, a, r);
        if outcome == RegisterOutcome::Registered(SelfDelegation::NotAttempted) {
            let _ = self_delegate(s, r.native_token_tag, r.chain, r.now, r.user, r.user, 0);
        }
        outcome
    }
    // Includes the two rows whose wrapper refuses a native tag of 2 or 0x101
    // that the owner's low-byte test let through.
    assert_eq!(
        replay(&propagate, 0),
        [
            "delegate_err_95",
            "delegate_err_9b",
            "delegate_err_10c",
            "delegate_err_10b",
            "owner_native_2",
            "owner_native_0x101"
        ]
    );
    // With the native-token tag clear the wrapper refuses before any call, so
    // that zero-amount row cannot tell the difference.
    assert_eq!(
        replay(&zero_too, 0),
        ["ok_zero_wei_zero_min", "disabled_zero_wei_zero_min"]
    );
    // An argument block with mode 1 (unchecked undelegate) instead of 2.
    // Every row that reaches 0x3c34fd0 must detect it.
    let reaching: Vec<&str> = rows()
        .into_iter()
        .filter(|r| r.events.iter().any(|e| e.starts_with("delegate:")))
        .map(|r| r.scenario)
        .collect();
    assert_eq!(reaching.len(), 12);
    assert_eq!(replay(&register_validator::<Stub>, 1), reaching);
    let bound = rows()
        .into_iter()
        .find(|r| r.scenario == "wei_bound")
        .unwrap();
    assert_eq!(bound.wei, INITIAL_WEI_BOUND);
}

fn profile(disable_delegations: bool) -> ValidatorProfileInput {
    ValidatorProfileInput {
        node_ip: [8, 8, 4, 4],
        name: "validator".into(),
        description: "self-delegation replay".into(),
        commission_bps: 100,
        disable_delegations,
        signer: [0x99; 20],
    }
}

#[test]
fn staking_front_end_agrees_with_every_row_that_reaches_or_stops_before_registration() {
    let rows: Vec<Row> = rows()
        .into_iter()
        .filter(|r| r.route == "owner" && r.register == 0x1a2)
        .collect();
    assert_eq!(rows.len(), 32);
    for row in &rows {
        let mut lifecycle = ValidatorLifecycleState {
            permissionless: row.allowlist == "open",
            allowlist: allowlist(row.allowlist),
            native_token_exists: row.native as u8 != 0,
            self_delegation_requirement: row.min_self,
            ..Default::default()
        };
        let tag = lifecycle
            .register_validator_with_jail_flag(
                row.chain,
                NOW,
                USER,
                profile(row.disable),
                row.wei,
                row.balance,
                true,
            )
            .map_or_else(|e| e.native_tag(), |()| 0x1a2);
        assert_eq!(tag, row.out_tag, "{}", row.scenario);
    }
}

fn models() -> (ValidatorLifecycleState, DelegationState) {
    let lifecycle = ValidatorLifecycleState {
        permissionless: true,
        native_token_exists: true,
        self_delegation_requirement: 10_000,
        ..Default::default()
    };
    let mut delegation = DelegationState {
        native_token_exists: true,
        current_epoch: Some(7),
        self_delegation_requirement: 10_000,
        ..Default::default()
    };
    delegation.user_balances.insert(USER, 150_000);
    delegation.pending_withdrawals.insert(USER, 20_000);
    // No registration rows are supplied: registration itself creates the
    // [state+0x10] and +0x288 rows 0x3c34fd0 reads (registration-rows packet).
    (lifecycle, delegation)
}

/// The rows the register arm of 0x3c3d480 leaves for 0x3c34fd0, as observed in
/// research/work-items/RE-010-node115-validator-registration-rows/rows.tsv:
/// the +0x10 row holds two zero words and the +0x288 row carries `now` with its
/// flag clear; the +0xd0 profile row keeps the action's disable byte +0x50
/// (RE-010-node115-registration-profile-flag/flag.tsv).
fn assert_registration_rows(delegation: &DelegationState, current_stake: u64, disabled: bool) {
    assert_eq!(
        delegation.active_stakes[&USER],
        ActiveValidatorStake {
            epoch_min_stake: 0,
            current_stake,
        }
    );
    assert_eq!(
        delegation.validators[&USER],
        ValidatorDelegationInfo {
            profile_disabled: disabled,
            delegations_disabled: false,
            registered_at: NOW,
        }
    );
}

/// The ledger rows a self-delegation writes; registration leaves them alone.
fn ledger(delegation: &DelegationState) -> impl PartialEq + std::fmt::Debug {
    (
        delegation.user_balances.clone(),
        delegation.user_delegations.clone(),
        delegation.validator_total_delegated.clone(),
        delegation.validator_delegators.clone(),
    )
}

fn request(initial_wei: u64) -> RegisterRequest {
    RegisterRequest {
        permissionless: true,
        chain: StakingChain::Mainnet,
        self_delegation_requirement: 10_000,
        native_token_tag: 1,
        now: NOW,
        user: USER,
        disable_delegations: false,
        initial_wei,
    }
}

fn run(
    lifecycle: &mut ValidatorLifecycleState,
    delegation: &mut DelegationState,
    initial_wei: u64,
) -> RegisterOutcome {
    let mut models = StakingModels {
        lifecycle,
        delegation,
        profile: profile(false),
        skip_jail: true,
    };
    register_validator(&mut models, &BTreeSet::new(), &request(initial_wei))
}

#[test]
fn self_delegation_is_the_first_ledger_mutation() {
    let (mut lifecycle, mut delegation) = models();
    let outcome = run(&mut lifecycle, &mut delegation, 100_000);
    assert_eq!(
        outcome,
        RegisterOutcome::Registered(SelfDelegation::Applied)
    );
    assert!(lifecycle.validators.contains_key(&USER));
    assert_registration_rows(&delegation, 100_000, false);
    assert_eq!(delegation.user_balances[&USER], 50_000);
    assert_eq!(delegation.available_to_delegate(&USER), 30_000);
    let row = delegation.user_delegations[&USER][&USER];
    assert_eq!(row.amount, 100_000);
    assert_eq!(row.locked_until, add_secs_saturating(NOW, 86_400));
    assert_eq!(delegation.validator_total_delegated[&USER], 100_000);
    assert_eq!(delegation.active_stakes[&USER].current_stake, 100_000);
    assert_eq!(
        delegation.validator_delegators[&USER][&USER],
        EpochMinStake {
            current: 100_000,
            epoch_min: 0,
            last_epoch: 7
        }
    );
}

#[test]
fn a_failed_self_delegation_keeps_registration_and_writes_no_ledger_row() {
    let (mut lifecycle, mut delegation) = models();
    delegation.current_epoch = None;
    let before = ledger(&delegation);
    let outcome = run(&mut lifecycle, &mut delegation, 100_000);
    assert_eq!(
        outcome,
        RegisterOutcome::Registered(SelfDelegation::Discarded(0x9b))
    );
    assert_eq!(outcome.native_tag(), 0x1a2);
    assert!(lifecycle.validators.contains_key(&USER));
    // The registration rows survive the dropped refusal; no ledger row moves.
    assert_registration_rows(&delegation, 0, false);
    assert_eq!(ledger(&delegation), before);
}

#[test]
fn registration_replaces_a_runtime_row_and_clears_its_flag() {
    // rows.tsv `ring_hit_flag_set`, `ring_hit_wrapped`, `tree_32_hit`: an
    // existing +0x288 row is replaced, so a set flag no longer refuses 0x10c.
    let (mut lifecycle, mut delegation) = models();
    delegation.validators.insert(
        USER,
        ValidatorDelegationInfo {
            profile_disabled: true,
            delegations_disabled: true,
            registered_at: JailingTime::new(0x11, 0x22, 0x33),
        },
    );
    let outcome = run(&mut lifecycle, &mut delegation, 100_000);
    assert_eq!(
        outcome,
        RegisterOutcome::Registered(SelfDelegation::Applied)
    );
    // The action's clear byte replaces the stale profile flag as well.
    assert_registration_rows(&delegation, 100_000, false);

    // Without the registration rows 0x3c34fd0 refuses 0x95 (the earlier
    // premise); registration now creates them, so the refusal needs a row
    // removed after registration and before the self-delegation.
    let (mut lifecycle, mut delegation) = models();
    let mut staking = StakingModels {
        lifecycle: &mut lifecycle,
        delegation: &mut delegation,
        profile: profile(false),
        skip_jail: true,
    };
    assert_eq!(staking.register(&request(100_000)), Ok(()));
    staking.delegation.active_stakes.clear();
    let before = ledger(staking.delegation);
    let call = DelegationCall {
        mode: 2,
        flag: 0,
        amount: 100_000,
        now: NOW,
        from: USER,
        to: USER,
        chain: StakingChain::Mainnet,
    };
    assert_eq!(staking.delegate(&call), Err(0x95));
    assert_eq!(ledger(staking.delegation), before);
}

/// research/work-items/RE-010-node115-registration-profile-flag/flag.tsv: the
/// action byte +0x50 is cloned (0x2cd8598), copied by 0x469b540 (0x469b65a) and
/// stored in the user's +0xd0 profile row by 0x3cdd700. 0x3c34fd0 then refuses
/// a lockup delegation to the new validator with 0x10c (0x3c35487) and lets a
/// no-lockup one past that check (0x3c35189). With the requirement and the
/// initial amount zero the owner does not test the byte, so a registration with
/// delegations disabled succeeds.
#[test]
fn registration_keeps_the_action_disable_flag_that_later_delegations_meet() {
    for disabled in [false, true] {
        let (mut lifecycle, mut delegation) = models();
        lifecycle.self_delegation_requirement = 0;
        delegation.self_delegation_requirement = 0;
        delegation.user_balances.insert(USER2, 1_000);
        let mut staking = StakingModels {
            lifecycle: &mut lifecycle,
            delegation: &mut delegation,
            // The opposite flag: registration must take it from the action.
            profile: profile(!disabled),
            skip_jail: true,
        };
        let request = RegisterRequest {
            self_delegation_requirement: 0,
            disable_delegations: disabled,
            ..request(0)
        };
        assert_eq!(
            register_validator(&mut staking, &BTreeSet::new(), &request),
            RegisterOutcome::Registered(SelfDelegation::NotAttempted)
        );
        assert_eq!(
            staking.lifecycle.validators[&USER]
                .profile
                .disable_delegations,
            disabled
        );
        assert_registration_rows(staking.delegation, 0, disabled);

        let delegation = staking.delegation;
        let before = ledger(delegation);
        if disabled {
            assert_eq!(delegate_500(delegation, false), Err(0x10c));
            assert_eq!(ledger(delegation), before);
        } else {
            assert_eq!(delegate_500(delegation, false), Ok(()));
        }
        // The +0x288 flag registration cleared does not refuse either mode.
        assert_eq!(delegate_500(delegation, true), Ok(()));
        assert_eq!(
            delegation.validator_total_delegated[&USER],
            if disabled { 500 } else { 1_000 }
        );
    }
}

/// A second delegator's delegation of 500 to the registered validator.
fn delegate_500(delegation: &mut DelegationState, no_lockup: bool) -> Result<(), u16> {
    delegation
        .delegate_or_undelegate(
            StakingChain::Mainnet,
            NOW,
            USER2,
            USER,
            500,
            DelegationMode::Delegate { no_lockup },
        )
        .map_err(|error| error.native_tag())
}

#[test]
fn front_end_and_registration_failures_write_nothing() {
    // Available balance is 130_000 (150_000 less 20_000 pending).
    let (mut lifecycle, mut delegation) = models();
    let (lifecycle_before, delegation_before) = (lifecycle.clone(), delegation.clone());
    assert_eq!(
        run(&mut lifecycle, &mut delegation, 130_001),
        RegisterOutcome::Rejected(0x10b)
    );
    assert_eq!(
        run(&mut lifecycle, &mut delegation, 9_999),
        RegisterOutcome::Rejected(0x145)
    );
    assert_eq!(
        run(&mut lifecycle, &mut delegation, INITIAL_WEI_BOUND),
        RegisterOutcome::InvalidAmount(INITIAL_WEI_BOUND)
    );
    assert_eq!(lifecycle, lifecycle_before);
    assert_eq!(delegation, delegation_before);

    // An address already registered passes the front end and fails inside
    // 0x3c3d480 (0x97); the self-delegation is never reached.
    let (mut lifecycle, mut delegation) = models();
    assert_eq!(
        run(&mut lifecycle, &mut delegation, 100_000),
        RegisterOutcome::Registered(SelfDelegation::Applied)
    );
    let (lifecycle_before, delegation_before) = (lifecycle.clone(), delegation.clone());
    assert_eq!(
        run(&mut lifecycle, &mut delegation, 10_000),
        RegisterOutcome::Rejected(0x97)
    );
    assert_eq!(lifecycle, lifecycle_before);
    assert_eq!(delegation, delegation_before);
}
