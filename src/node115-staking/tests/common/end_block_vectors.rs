//! Rows of `RE-008-i3928-staking-end-block-emulation/vectors.tsv`: blocks that `0x3c3f780` of
//! node #115 ran on its own bytes. Also read by a test of `hl-node`.

use std::collections::{BTreeMap, BTreeSet};

use node115_staking::end_block::RewardCycle;
use node115_staking::rewards::StakingPeriodicBuckets;
use node115_staking::snapshot::history::{HistoryRows, StakeHistory, StakingHistories};
use node115_staking::snapshot::membership::{HistoryPolicy, StakeRow};
use node115_staking::validator_lifecycle::{RegisteredValidator, ValidatorProfileInput};
use node115_staking::{
    ActiveValidatorStake, Address, DelegationState, EpochMinStake, JailingTime, StakingChain,
    UserDelegation, ValidatorDelegationInfo, ValidatorLifecycleState,
};

const VECTORS: &str = include_str!(
    "../../../../research/work-items/RE-008-i3928-staking-end-block-emulation/vectors.tsv"
);

pub struct Block {
    pub round: u64,
    pub now: JailingTime,
    pub supply: Option<u64>,
    /// The calls of `0x3c3f780` in order, with the flag that says whether a step is due.
    pub calls: &'static str,
    pub staged: &'static str,
    pub delegated: &'static str,
    /// The state that the block left.
    pub after: &'static str,
}

pub struct State {
    pub chain: StakingChain,
    pub stakes: DelegationState,
    pub lockups: BTreeMap<Address, JailingTime>,
    pub validators: ValidatorLifecycleState,
    pub cycle: RewardCycle,
    pub histories: StakingHistories,
    pub limit: Option<usize>,
}

pub struct Case {
    pub name: &'static str,
    pub state: State,
    pub before: &'static str,
    pub blocks: Vec<Block>,
}

fn key(hex: &str) -> Address {
    [u8::from_str_radix(hex, 16).unwrap(); 20]
}

fn num(text: &str) -> u64 {
    text.parse().unwrap()
}

fn optional(text: &str) -> Option<u64> {
    (text != "none").then(|| num(text))
}

fn time(text: &str) -> Option<JailingTime> {
    let v: Vec<&str> = (text != "none").then(|| text.split('.').collect())?;
    Some(JailingTime::new(num(v[0]) as i32, num(v[1]) as u32, num(v[2]) as u32))
}

fn list(text: &'static str, separator: char) -> Vec<&'static str> {
    if text == "-" || text == "~" { Vec::new() } else { text.split(separator).collect() }
}

/// `key:rest` rows.
fn rows(text: &'static str) -> impl Iterator<Item = (Address, &'static str)> {
    list(text, '+').into_iter().map(|row| {
        let (k, rest) = row.split_once(':').unwrap();
        (key(k), rest)
    })
}

fn fields(text: &'static str) -> BTreeMap<&'static str, &'static str> {
    text.split(';').map(|field| field.split_once('=').unwrap()).collect()
}

fn stakes(text: &'static str, separator: char) -> BTreeMap<Address, ActiveValidatorStake> {
    let row = |row: &'static str| {
        let v: Vec<_> = row.split(':').collect();
        (key(v[0]), ActiveValidatorStake { epoch_min_stake: num(v[1]), current_stake: num(v[2]) })
    };
    list(text, separator).into_iter().map(row).collect()
}

fn state(init: &'static str, before: &'static str) -> State {
    let (i, s) = (fields(init), fields(before));
    let mut out = DelegationState { active_stakes: stakes(s["active"], '+'), ..Default::default() };
    let disabled: BTreeMap<_, _> = rows(i["profiles"]).collect();
    for (validator, flag) in rows(i["runtime"]) {
        let info = ValidatorDelegationInfo {
            profile_disabled: disabled.get(&validator) == Some(&"1"),
            delegations_disabled: flag == "1",
            registered_at: JailingTime::EPOCH,
        };
        out.validators.insert(validator, info);
    }
    out.pending_withdrawals = rows(i["pending"]).map(|(user, wei)| (user, num(wei))).collect();
    let mut lockups = BTreeMap::new();
    for (user, rest) in rows(s["balances"]) {
        let (amount, until) = rest.split_once(':').unwrap();
        out.user_balances.insert(user, num(amount));
        lockups.extend(time(until).map(|until| (user, until)));
    }
    for row in list(s["dlg"], '+') {
        let (user, inner) = row.split_once('>').unwrap();
        for row in list(inner, ',') {
            let v: Vec<_> = row.split(':').collect();
            let stake = UserDelegation { amount: num(v[1]), locked_until: time(v[2]).unwrap() };
            out.user_delegations.entry(key(user)).or_default().insert(key(v[0]), stake);
        }
    }
    for row in list(s["vals"], '+') {
        let v: Vec<_> = row.split('>').collect();
        out.validator_total_delegated.insert(key(v[0]), num(v[1]));
        for row in list(v[2], ',') {
            let n: Vec<_> = row.split(':').collect();
            let stake = EpochMinStake { current: num(n[1]), epoch_min: num(n[2]), last_epoch: num(n[3]) };
            out.validator_delegators.entry(key(v[0])).or_default().insert(key(n[0]), stake);
        }
    }

    let commission: BTreeMap<_, _> = rows(i["commission"]).collect();
    let mut validators = ValidatorLifecycleState {
        permissionless: true,
        jailed_signers: list(s["jailed"], '+').into_iter().map(key).collect(),
        ..Default::default()
    };
    for (owner, signer) in rows(i["signers"]) {
        let profile = ValidatorProfileInput {
            node_ip: [1, 1, 1, 1],
            name: "name".into(),
            description: String::new(),
            commission_bps: num(commission[&owner]),
            disable_delegations: disabled[&owner] == "1",
            signer: key(signer),
        };
        let total_delegated = out.validator_total_delegated.get(&owner).copied().unwrap_or(0);
        let row = RegisteredValidator {
            profile,
            registered_at: JailingTime::EPOCH,
            last_signer_or_ip_change: JailingTime::EPOCH,
            total_delegated,
        };
        validators.validators.insert(owner, row);
    }
    for (signer, rest) in rows(s["retired"]) {
        let (round, owner) = rest.split_once(':').unwrap();
        validators.retired_signers.insert(signer);
        validators.retired_signer_rounds.insert(signer, num(round));
        validators.retired_signer_owners.insert(signer, key(owner));
    }

    let history = list(s["history"], '+').into_iter().map(|row| {
        let v: Vec<_> = row.split('>').collect();
        let limit = optional(v[1]).map(|limit| limit as usize);
        (num(v[0]), StakeRow { limit, active: stakes(v[2], ',') })
    });
    assert_eq!(s["jail_history"], "-");
    let policy = |interval, capacity| HistoryPolicy { interval: num(i[interval]), capacity: num(i[capacity]) as usize };
    let histories = StakingHistories {
        jailed: HistoryRows::Ring(Default::default()),
        jail_policy: policy("jail_period", "jail_keep"),
        stakes: StakeHistory { rows: HistoryRows::Ring(history.collect()), anchor: num(i["anchor"]) },
        stake_policy: policy("period", "n_keep"),
    };
    let last: Vec<_> = s["last"].split(':').map(num).collect();
    let cycle = RewardCycle {
        buckets: StakingPeriodicBuckets {
            stage_period_ms: num(i["stage"]),
            last_stage_bucket: last[0],
            distribute_period_ms: num(i["distribute"]),
            last_distribute_bucket: last[1],
            decay_period_ms: num(i["decay"]),
            last_decay_bucket: last[2],
        },
        reserve: optional(s["reserve"]),
        staged: rows(s["staged"]).map(|(validator, wei)| (validator, num(wei))).collect(),
    };
    let chain = match i["chain"] {
        "2" => StakingChain::Testnet,
        "3" => StakingChain::Mainnet,
        other => panic!("chain {other}"),
    };
    let limit = optional(i["limit"]).map(|limit| limit as usize);
    State { chain, stakes: out, lockups, validators, cycle, histories, limit }
}

pub fn cases() -> Vec<Case> {
    let mut out: Vec<Case> = Vec::new();
    let mut lines = VECTORS.lines();
    assert_eq!(lines.next(), Some("case\tstep\tinput\tcalls\tstaged\tdelegated\tstate"));
    for line in lines {
        let v: Vec<_> = line.split('\t').collect();
        let &[name, step, input, calls, staged, delegated, after] = &v[..] else { panic!("{line}") };
        if step == "init" {
            out.push(Case { name, state: state(input, after), before: after, blocks: Vec::new() });
            continue;
        }
        let input = fields(input);
        let (round, now) = (num(input["round"]), time(input["time"]).unwrap());
        let supply = optional(input["supply"]);
        let case = out.last_mut().unwrap();
        assert_eq!((case.name, num(step)), (name, case.blocks.len() as u64));
        case.blocks.push(Block { round, now, supply, calls, staged, delegated, after });
    }
    out
}

fn join(rows: impl IntoIterator<Item = String>, separator: &str) -> String {
    let rows: Vec<_> = rows.into_iter().collect();
    if rows.is_empty() { "-".into() } else { rows.join(separator) }
}

fn show_time(time: Option<&JailingTime>) -> String {
    time.map_or("none".into(), |t| format!("{}.{}.{}", t.major, t.seconds, t.nanos))
}

fn show(value: Option<impl ToString>) -> String {
    value.map_or("none".into(), |value| value.to_string())
}

fn show_stakes(stakes: &BTreeMap<Address, ActiveValidatorStake>, separator: &str) -> String {
    let row = |(v, s): (&Address, &ActiveValidatorStake)| {
        format!("{:02x}:{}:{}", v[0], s.epoch_min_stake, s.current_stake)
    };
    join(stakes.iter().map(row), separator)
}

fn rows_of<V>(rows: &HistoryRows<V>) -> Vec<(u64, &V)> {
    match rows {
        HistoryRows::Ring(rows) => rows.iter().map(|(round, row)| (*round, row)).collect(),
        HistoryRows::Tree(rows) => rows.iter().map(|(round, row)| (*round, row)).collect(),
    }
}

pub fn show_history(history: &StakeHistory<StakeRow>) -> String {
    let row = |(round, row): (u64, &StakeRow)| format!("{round}>{}>{}", show(row.limit), show_stakes(&row.active, ","));
    join(rows_of(&history.rows).into_iter().map(row), "+")
}

pub fn show_jail_history(rows: &HistoryRows<BTreeSet<Address>>) -> String {
    let row = |(round, keys): (u64, &BTreeSet<Address>)| {
        format!("{round}>{}", join(keys.iter().map(|key| format!("{:02x}", key[0])), ","))
    };
    join(rows_of(rows).into_iter().map(row), "+")
}

/// The state as in the last column, but without the rows of jailed signers.
pub fn show_state(
    stakes: &DelegationState,
    balances: &BTreeMap<Address, u64>,
    lockups: &BTreeMap<Address, JailingTime>,
    validators: &ValidatorLifecycleState,
    history: &StakeHistory<StakeRow>,
    cycle: &RewardCycle,
) -> String {
    let balance = |(user, wei): (&Address, &u64)| format!("{:02x}:{wei}:{}", user[0], show_time(lockups.get(user)));
    let users = stakes.user_delegations.iter().map(|(user, rows)| {
        let row = |(v, d): (&Address, &UserDelegation)| {
            format!("{:02x}:{}:{}", v[0], d.amount, show_time(Some(&d.locked_until)))
        };
        format!("{:02x}>{}", user[0], join(rows.iter().map(row), ","))
    });
    let totals = stakes.validator_total_delegated.iter().map(|(validator, total)| {
        let rows = stakes.validator_delegators.get(validator).into_iter().flatten();
        let row = |(u, e): (&Address, &EpochMinStake)| format!("{:02x}:{}:{}:{}", u[0], e.current, e.epoch_min, e.last_epoch);
        format!("{:02x}>{total}>{}", validator[0], join(rows.map(row), ","))
    });
    let retired = validators.retired_signers.iter().map(|s| {
        format!("{:02x}:{}:{:02x}", s[0], validators.retired_signer_rounds[s], validators.retired_signer_owners[s][0])
    });
    let b = &cycle.buckets;
    [
        ("active", show_stakes(&stakes.active_stakes, "+")),
        ("balances", join(balances.iter().map(balance), "+")),
        ("dlg", join(users, "+")),
        ("vals", join(totals, "+")),
        ("history", show_history(history)),
        ("jailed", join(validators.jailed_signers.iter().map(|s| format!("{:02x}", s[0])), "+")),
        ("retired", join(retired, "+")),
        ("staged", join(cycle.staged.iter().map(|(v, wei)| format!("{:02x}:{wei}", v[0])), "+")),
        ("reserve", show(cycle.reserve)),
        ("last", format!("{}:{}:{}", b.last_stage_bucket, b.last_distribute_bucket, b.last_decay_bucket)),
    ]
    .map(|(name, value)| format!("{name}={value}"))
    .join(";")
}

/// `state` of a row as [`show_state`] writes it, and its rows of jailed signers.
pub fn expected(state: &str) -> (String, &str) {
    let (left, rest) = state.split_once(";jail_history=").unwrap();
    let (jails, right) = rest.split_once(';').unwrap();
    (format!("{left};{right}"), jails)
}

/// Rewards that are staged when a distribution finds no epoch are gone (`0x422ad46`). One case has
/// some, from its first block on.
pub fn lost(case: &str) -> u128 {
    if case == "staged_without_epoch" { 77 } else { 0 }
}

/// Stake of any kind. Rewards only move it.
pub fn total(stakes: &DelegationState, balances: &BTreeMap<Address, u64>, cycle: &RewardCycle) -> u128 {
    let delegated = stakes.user_delegations.values().flat_map(BTreeMap::values).map(|d| d.amount);
    let wei = delegated.chain(balances.values().copied()).chain(cycle.staged.values().copied());
    wei.chain(cycle.reserve).map(u128::from).sum()
}
