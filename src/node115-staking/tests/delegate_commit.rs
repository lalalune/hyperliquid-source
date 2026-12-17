//! Replays node #115 `0x3c34fd0` in mode 2 past the `0x10b` test of
//! `0x4221f40` (research/work-items/RE-010-node115-delegate-commit) through
//! `DelegationState`. Every row the target lets past the test returns `0x1a2`:
//! the debit at `0x4222002` takes the amount from the `+0x228` balance word
//! (not from the available amount), the delegation, the validator total and
//! the delegator's epoch record add it with saturation instead of a refusal,
//! and `0x4225a30` adds it to the active stake.
//!
//! The table's `changed` column lists every heap byte the target writes. The
//! test maps those bytes to model fields and requires the whole model state
//! after the call to equal the state before it, with exactly the named fields
//! set to the table's values: a model that writes anything else fails.

use std::collections::{BTreeMap, BTreeSet};

use node115_staking::{
    ActiveValidatorStake, DelegationMode, DelegationState, EpochMinStake, JailingTime,
    StakingChain, UserDelegation, ValidatorDelegationInfo,
};

const TABLE: &str =
    include_str!("../../../research/work-items/RE-010-node115-delegate-commit/commit.tsv");
const USER: [u8; 20] = [0x31; 20];
const VALIDATOR: [u8; 20] = [0x61; 20];
const OTHER: [u8; 20] = [0x70; 20];
// The target's times are chrono-packed; the model counts days. The table
// states locked-until times relative to `now`, which both can express.
const NOW: JailingTime = JailingTime::new(800_000, 3_600, 0);
const OLD: JailingTime = JailingTime::new(799_934, 5, 0);
const EPOCH: u64 = 7;
/// Inner ring rows of the target harness (verify.py `build`): 0x30 bytes, key
/// at +0, value at +0x18.
const ROW: usize = 0x30;

/// What a heap byte of the target harness holds, in model terms.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Field {
    /// `+0x10` active row value: epoch minimum (+0x18), current (+0x20).
    ActiveMinimum,
    ActiveCurrent,
    /// `+0x228` row value word at +0x18.
    Balance,
    /// `+0x268`, `+0xd0` and `+0x288` rows: `pending_withdrawals`,
    /// `profile_disabled` and `delegations_disabled`.
    Pending,
    Profile,
    Runtime,
    /// The user's `+0xf0` row (inner ring header at +0x18..0x38): a new
    /// key in `user_delegations[USER]`.
    UserMap,
    /// The validator's `+0x110` row: inner ring header (+0x18..0x38, a new
    /// key in `validator_delegators[VALIDATOR]`) and total (+0x38).
    ValidatorMap,
    Total,
    /// `user_delegations[USER][VALIDATOR]`: key and padding of a new row,
    /// amount (+0x18), locked until (+0x20..0x2c).
    DelegationRow,
    DelegationAmount,
    DelegationLockedUntil,
    /// `user_delegations[USER][OTHER]`.
    OtherDelegation,
    /// `validator_delegators[VALIDATOR][USER]`: key and padding of a new
    /// record, current (+0x18), epoch minimum (+0x20), last epoch (+0x28).
    RecordRow,
    RecordCurrent,
    RecordMinimum,
    RecordEpoch,
    /// `validator_delegators[VALIDATOR][OTHER]`.
    OtherRecord,
    /// State headers, the argument block, the history row and unused words.
    Elsewhere,
}

fn number(field: &str) -> u64 {
    field.parse().unwrap()
}

fn optional(field: &str) -> Option<u64> {
    (field != "-").then(|| number(field))
}

fn chain(field: &str) -> StakingChain {
    match field {
        "0" => StakingChain::Local,
        "1" => StakingChain::Sandbox,
        "2" => StakingChain::Testnet,
        "3" => StakingChain::Mainnet,
        other => panic!("chain {other}"),
    }
}

fn record(field: &str) -> EpochMinStake {
    let words: Vec<u64> = field.split('/').map(number).collect();
    EpochMinStake {
        current: words[0],
        epoch_min: words[1],
        last_epoch: words[2],
    }
}

fn time(when: &str) -> JailingTime {
    match when {
        "now" => NOW,
        "old" => OLD,
        later => {
            let seconds: u32 = later
                .strip_prefix("now+")
                .and_then(|s| s.strip_suffix('s'))
                .unwrap()
                .parse()
                .unwrap();
            let total = NOW.seconds + seconds;
            JailingTime::new(
                NOW.major + i32::try_from(total / 86_400).unwrap(),
                total % 86_400,
                NOW.nanos,
            )
        }
    }
}

/// The field a changed byte belongs to. `other_dlg` and `other_rec` are the
/// ring indexes of the OTHER rows: 1 behind an existing USER row, else 0.
fn field(region: &str, offset: usize, other_dlg: usize, other_rec: usize) -> Field {
    use Field::*;
    let (row, at) = (offset / ROW, offset % ROW);
    match region {
        "active" => match offset {
            0x18..0x20 => ActiveMinimum,
            0x20..0x28 => ActiveCurrent,
            _ => Elsewhere,
        },
        "balance" if (0x18..0x20).contains(&offset) => Balance,
        "pending" => Pending,
        "profile" => Profile,
        "runtime" => Runtime,
        "delegations" if (0x18..0x38).contains(&offset) => UserMap,
        "validators" => match offset {
            0x18..0x38 => ValidatorMap,
            0x38..0x40 => Total,
            _ => Elsewhere,
        },
        "dlg" if row == other_dlg => OtherDelegation,
        "dlg" => match at {
            0x18..0x20 => DelegationAmount,
            0x20..0x2c => DelegationLockedUntil,
            _ => DelegationRow,
        },
        "rec" if row == other_rec => OtherRecord,
        "rec" => match at {
            0x18..0x20 => RecordCurrent,
            0x20..0x28 => RecordMinimum,
            0x28..0x30 => RecordEpoch,
            _ => RecordRow,
        },
        _ => Elsewhere,
    }
}

/// Parses `region+0xA..0xB,...` into the fields its bytes belong to.
fn named(changed: &str, other_dlg: usize, other_rec: usize) -> BTreeSet<Field> {
    let hex = |s: &str| usize::from_str_radix(s.strip_prefix("0x").unwrap(), 16).unwrap();
    let mut fields = BTreeSet::new();
    for span in changed.split(',').filter(|s| *s != "-") {
        let (region, range) = span.split_once('+').unwrap();
        let (start, end) = range.split_once("..").unwrap();
        for offset in hex(start)..hex(end) {
            fields.insert(field(region, offset, other_dlg, other_rec));
        }
    }
    fields
}

fn state(f: &[&str]) -> DelegationState {
    let mut s = DelegationState {
        native_token_exists: true,
        current_epoch: Some(EPOCH),
        ..Default::default()
    };
    s.active_stakes.insert(
        VALIDATOR,
        ActiveValidatorStake {
            epoch_min_stake: 0,
            current_stake: 5_000,
        },
    );
    s.validators.insert(
        VALIDATOR,
        ValidatorDelegationInfo {
            profile_disabled: false,
            delegations_disabled: false,
            registered_at: NOW,
        },
    );
    s.user_balances.insert(USER, number(f[3]));
    if let Some(pending) = optional(f[4]) {
        s.pending_withdrawals.insert(USER, pending);
    }
    let mut delegations = BTreeMap::from([(
        OTHER,
        UserDelegation {
            amount: 77,
            locked_until: OLD,
        },
    )]);
    if let Some((amount, "old")) = f[6].split_once('@') {
        let amount = number(amount);
        delegations.insert(
            VALIDATOR,
            UserDelegation {
                amount,
                locked_until: OLD,
            },
        );
    }
    s.user_delegations.insert(USER, delegations);
    s.validator_total_delegated.insert(VALIDATOR, number(f[8]));
    let mut records = BTreeMap::from([(
        OTHER,
        EpochMinStake {
            current: 9,
            epoch_min: 9,
            last_epoch: 9,
        },
    )]);
    if f[7] != "-" {
        records.insert(USER, record(f[7]));
    }
    s.validator_delegators.insert(VALIDATOR, records);
    s
}

/// The state the target leaves: `before` with the table's after values,
/// checking that `changed` names exactly the fields whose values differ.
fn expected(f: &[&str], before: &DelegationState) -> DelegationState {
    use Field::*;
    let mut after = before.clone();
    after.user_balances.insert(USER, number(f[12]));
    let (amount, when) = f[13].split_once('@').unwrap();
    let delegation = UserDelegation {
        amount: number(amount),
        locked_until: time(when),
    };
    after
        .user_delegations
        .get_mut(&USER)
        .unwrap()
        .insert(VALIDATOR, delegation);
    after
        .validator_total_delegated
        .insert(VALIDATOR, number(f[14]));
    let rec = record(f[15]);
    after
        .validator_delegators
        .get_mut(&VALIDATOR)
        .unwrap()
        .insert(USER, rec);
    let (minimum, current) = f[16].split_once('/').unwrap();
    let active = ActiveValidatorStake {
        epoch_min_stake: number(minimum),
        current_stake: number(current),
    };
    after.active_stakes.insert(VALIDATOR, active);

    let old = before.user_delegations[&USER].get(&VALIDATOR);
    let old_rec = before.validator_delegators[&VALIDATOR].get(&USER);
    let old_active = before.active_stakes[&VALIDATOR];
    let differs = [
        (
            ActiveMinimum,
            old_active.epoch_min_stake != active.epoch_min_stake,
        ),
        (
            ActiveCurrent,
            old_active.current_stake != active.current_stake,
        ),
        (
            Balance,
            before.user_balances[&USER] != after.user_balances[&USER],
        ),
        (UserMap, old.is_none()),
        (DelegationRow, old.is_none()),
        (
            DelegationAmount,
            old.map(|d| d.amount) != Some(delegation.amount),
        ),
        (
            DelegationLockedUntil,
            old.map(|d| d.locked_until) != Some(delegation.locked_until),
        ),
        (
            Total,
            before.validator_total_delegated[&VALIDATOR]
                != after.validator_total_delegated[&VALIDATOR],
        ),
        (ValidatorMap, old_rec.is_none()),
        (RecordRow, old_rec.is_none()),
        (
            RecordCurrent,
            old_rec.map(|r| r.current) != Some(rec.current),
        ),
        (
            RecordMinimum,
            old_rec.map(|r| r.epoch_min) != Some(rec.epoch_min),
        ),
        (
            RecordEpoch,
            old_rec.map(|r| r.last_epoch) != Some(rec.last_epoch),
        ),
    ];
    let want: BTreeSet<Field> = differs
        .into_iter()
        .filter_map(|(name, changed)| changed.then_some(name))
        .collect();
    let got = named(
        f[17],
        usize::from(old.is_some()),
        usize::from(old_rec.is_some()),
    );
    assert_eq!(
        got, want,
        "{}: the target's changed bytes are not the fields the table updates",
        f[0]
    );
    after
}

#[test]
fn delegations_that_pass_the_balance_test_commit_without_refusal() {
    let mut lines = TABLE.lines();
    assert_eq!(
        lines.next().unwrap(),
        "scenario\tchain\tno_lockup\tbalance\tpending\tamount\tdelegation\trecord\ttotal\tresult\t\
         reports\tdebit_store\tbalance_after\tdelegation_after\ttotal_after\trecord_after\t\
         active_after\tchanged"
    );
    let (mut replayed, mut contract) = (0, 0);
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 18, "{}", f[0]);
        assert_eq!(f[9], "0x1a2", "{}", f[0]);
        assert_eq!(f[11], "balance_row+0x18", "{}", f[0]);
        let before = state(&f);
        let target = expected(&f, &before);
        if f[0].starts_with("contract_") {
            // 0x4221f40 reached with a balance word below the amount: the
            // caller computes the available amount from that word, so the
            // model's `available_to_delegate` cannot exceed it.
            assert_eq!(f[10], "l1/src/qtys/impl_wei.rs:6:1/0");
            assert_eq!(f[12], "0");
            contract += 1;
            continue;
        }
        let mut s = before.clone();
        assert!(s.available_to_delegate(&USER) <= number(f[3]));
        let mode = DelegationMode::Delegate {
            no_lockup: f[2] == "1",
        };
        let got = s
            .delegate_or_undelegate_at(chain(f[1]), NOW, USER, VALIDATOR, number(f[5]), mode, None)
            .map_err(|e| e.native_tag());
        assert_eq!(got, Ok(()), "{}: the target returns 0x1a2", f[0]);
        assert_eq!(s.user_balances, target.user_balances, "{}: balance", f[0]);
        assert_eq!(
            s.user_delegations, target.user_delegations,
            "{}: delegations",
            f[0]
        );
        assert_eq!(
            s.validator_total_delegated, target.validator_total_delegated,
            "{}: total",
            f[0]
        );
        assert_eq!(
            s.validator_delegators, target.validator_delegators,
            "{}: records",
            f[0]
        );
        assert_eq!(
            s.active_stakes, target.active_stakes,
            "{}: active stake",
            f[0]
        );
        assert_eq!(
            s.pending_withdrawals, target.pending_withdrawals,
            "{}: pending",
            f[0]
        );
        assert_eq!(s.validators, target.validators, "{}: validator flags", f[0]);
        assert_eq!(s, target, "{}: a field the target leaves unchanged", f[0]);
        replayed += 1;
    }
    assert_eq!((replayed, contract), (13, 1));
}
