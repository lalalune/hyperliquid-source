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
    add_secs_saturating, ActiveValidatorStake, DelegationState, EpochMinStake, JailingTime,
    StakingChain, ValidatorDelegationInfo, ValidatorLifecycleState, ValidatorProfileInput,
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

type Owner = fn(&mut Stub, &BTreeSet<Address>, &RegisterRequest) -> RegisterOutcome;

/// Replays every row and returns the scenarios whose observation differs.
fn replay(owner: Owner, shift_mode: u64) -> Vec<&'static str> {
    let rows = rows();
    assert_eq!(rows.len(), 32);
    let mut differing = Vec::new();
    for row in &rows {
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
        if let RegisterOutcome::Registered(SelfDelegation::Discarded(tag)) = outcome {
            if delegated(&stub) {
                stub.events.push(format!("discard:{tag:#x}:delegate"));
            }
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
    assert_eq!(replay(register_validator::<Stub>, 0), Vec::<&str>::new());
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
    assert_eq!(
        replay(propagate, 0),
        [
            "delegate_err_95",
            "delegate_err_9b",
            "delegate_err_10c",
            "delegate_err_10b"
        ]
    );
    // With the native-token tag clear the wrapper refuses before any call, so
    // that zero-amount row cannot tell the difference.
    assert_eq!(
        replay(zero_too, 0),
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
    assert_eq!(replay(register_validator::<Stub>, 1), reaching);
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
    assert_eq!(rows.len(), 23);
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
    // Premise: the rows registration leaves for 0x3c34fd0 ([state+0x10] is
    // inserted as zero by 0x4225b80); node115-staking keeps them in this struct.
    delegation.active_stakes.insert(
        USER,
        ActiveValidatorStake {
            epoch_min_stake: 0,
            current_stake: 0,
        },
    );
    delegation.validators.insert(
        USER,
        ValidatorDelegationInfo {
            profile_disabled: false,
            delegations_disabled: false,
            registered_at: NOW,
        },
    );
    (lifecycle, delegation)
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
    let before = delegation.clone();
    let outcome = run(&mut lifecycle, &mut delegation, 100_000);
    assert_eq!(
        outcome,
        RegisterOutcome::Registered(SelfDelegation::Discarded(0x9b))
    );
    assert_eq!(outcome.native_tag(), 0x1a2);
    assert!(lifecycle.validators.contains_key(&USER));
    assert_eq!(delegation, before);

    // Without the [state+0x10] row the callee refuses first (0x95); the action
    // still succeeds.
    let (mut lifecycle, mut delegation) = models();
    delegation.active_stakes.clear();
    let before = delegation.clone();
    let outcome = run(&mut lifecycle, &mut delegation, 100_000);
    assert_eq!(
        outcome,
        RegisterOutcome::Registered(SelfDelegation::Discarded(0x95))
    );
    assert_eq!(delegation, before);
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
