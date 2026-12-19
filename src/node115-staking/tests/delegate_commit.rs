//! Replays node #115 `0x3c34fd0` in mode 2 past the `0x10b` test of
//! `0x4221f40` (research/work-items/RE-010-node115-delegate-commit) through
//! `DelegationState`. Every row the target lets past the test returns `0x1a2`:
//! the debit at `0x4222002` takes the amount from the `+0x228` balance word
//! (not from the available amount), the delegation, the validator total and
//! the delegator's epoch record add it with saturation instead of a refusal,
//! and `0x4225a30` adds it to the active stake unless the sum carries, when
//! it builds the error `0xc3`, drops it (`0x42320d0`) and stores nothing.
//! Absent `+0xf0`/`+0x110` outer rows are created empty; the lockup takes
//! the date maximum `0x4679d0` when the date addition fails. An existing
//! row's lockup restarts at `now` plus the lockup (`0x4222349`/`0x4222352`
//! read `now` at block+0x58), also when its lock runs past `now` or past
//! `now` plus the lockup; without lockup the row keeps its own time, also
//! when it runs past `now` plus the lockup (`0x42220da`/`0x42220e2`).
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
// The table writes the target's chrono-packed times as `days from CE:secs:
// nanos`, the model's words. `old` is 2025-04-10 00:00:05 (ordinal 100).
const OLD: JailingTime = JailingTime::new(739_351, 5, 0);
// 262142-12-31 23:59:59.999999999, the 12 bytes at 0x4679d0.
const DATE_MAX: JailingTime = JailingTime::new(95_745_399, 86_399, 999_999_999);
const EPOCH: u64 = 7;
/// Ring rows of the target harness (verify.py `build`): inner rows of 0x30
/// bytes, `+0xf0` rows of 0x38 and `+0x110` rows of 0x40; key at +0, value
/// at +0x18.
const ROW: usize = 0x30;
const USER_ROW: usize = 0x38;
const VALIDATOR_ROW: usize = 0x40;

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
    /// A new `+0xf0` row: the outer ring header (state `+0xf0..0x110`), and
    /// the row's key and padding.
    UserRing,
    UserKey,
    /// The user's `+0xf0` row value: inner ring header (+0x18..0x38), so a
    /// new key in `user_delegations[USER]`.
    UserMap,
    /// A new `+0x110` row: outer ring header (state `+0x110..0x130`), and the
    /// row's key and padding.
    ValidatorRing,
    ValidatorKey,
    /// The validator's `+0x110` row value: inner ring header (+0x18..0x38,
    /// a new key in `validator_delegators[VALIDATOR]`) and total (+0x38).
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
    /// Other state headers, the argument block, the history row and unused
    /// words.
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

/// `days:secs:nanos`.
fn stamp(field: &str) -> JailingTime {
    let words: Vec<&str> = field.split(':').collect();
    JailingTime::new(
        words[0].parse().unwrap(),
        words[1].parse().unwrap(),
        words[2].parse().unwrap(),
    )
}

fn time(when: &str, now: JailingTime) -> JailingTime {
    match when {
        "now" => now,
        "old" => OLD,
        "max" => DATE_MAX,
        later => match later.strip_prefix("now+") {
            Some(seconds) => {
                let seconds: u32 = seconds.strip_suffix('s').unwrap().parse().unwrap();
                let total = now.seconds + seconds;
                JailingTime::new(
                    now.major + i32::try_from(total / 86_400).unwrap(),
                    total % 86_400,
                    now.nanos,
                )
            }
            None => stamp(later),
        },
    }
}

/// The field a changed byte belongs to. `other_dlg` and `other_rec` are the
/// ring indexes of the OTHER rows: 1 behind an existing USER row, 0 in an
/// existing outer row without one, none in a new outer row.
fn field(region: &str, offset: usize, other_dlg: Option<usize>, other_rec: Option<usize>) -> Field {
    use Field::*;
    let (row, at) = (offset / ROW, offset % ROW);
    match region {
        "state" => match offset {
            0xf0..0x110 => UserRing,
            0x110..0x130 => ValidatorRing,
            _ => Elsewhere,
        },
        "active" => match offset {
            0x18..0x20 => ActiveMinimum,
            0x20..0x28 => ActiveCurrent,
            _ => Elsewhere,
        },
        "balance" if (0x18..0x20).contains(&offset) => Balance,
        "pending" => Pending,
        "profile" => Profile,
        "runtime" => Runtime,
        "delegations" if offset % USER_ROW < 0x18 => UserKey,
        "delegations" => UserMap,
        "validators" => match offset % VALIDATOR_ROW {
            0..0x18 => ValidatorKey,
            0x18..0x38 => ValidatorMap,
            _ => Total,
        },
        "dlg" if Some(row) == other_dlg => OtherDelegation,
        "dlg" => match at {
            0x18..0x20 => DelegationAmount,
            0x20..0x2c => DelegationLockedUntil,
            _ => DelegationRow,
        },
        "rec" if Some(row) == other_rec => OtherRecord,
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
fn named(changed: &str, other_dlg: Option<usize>, other_rec: Option<usize>) -> BTreeSet<Field> {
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

/// One table row, addressed by column name.
struct Row<'a> {
    header: &'a [&'a str],
    fields: Vec<&'a str>,
}

impl Row<'_> {
    fn get(&self, column: &str) -> &str {
        let index = self.header.iter().position(|c| *c == column).unwrap();
        self.fields[index]
    }

    fn name(&self) -> &str {
        self.get("scenario")
    }

    fn now(&self) -> JailingTime {
        stamp(self.get("now"))
    }
}

fn state(row: &Row) -> DelegationState {
    let mut s = DelegationState {
        native_token_exists: true,
        current_epoch: Some(EPOCH),
        ..Default::default()
    };
    s.active_stakes.insert(
        VALIDATOR,
        ActiveValidatorStake {
            epoch_min_stake: 0,
            current_stake: number(row.get("active")),
        },
    );
    s.validators.insert(
        VALIDATOR,
        ValidatorDelegationInfo {
            profile_disabled: false,
            delegations_disabled: false,
            registered_at: row.now(),
        },
    );
    s.user_balances.insert(USER, number(row.get("balance")));
    if let Some(pending) = optional(row.get("pending")) {
        s.pending_withdrawals.insert(USER, pending);
    }
    if row.get("delegation") != "absent" {
        let mut delegations = BTreeMap::from([(
            OTHER,
            UserDelegation {
                amount: 77,
                locked_until: OLD,
            },
        )]);
        // `amount@old`, or `amount@now+Ns` for a lock that runs past `now`.
        if let Some((amount, when)) = row.get("delegation").split_once('@') {
            delegations.insert(
                VALIDATOR,
                UserDelegation {
                    amount: number(amount),
                    locked_until: time(when, row.now()),
                },
            );
        }
        s.user_delegations.insert(USER, delegations);
    }
    if row.get("total") != "absent" {
        s.validator_total_delegated
            .insert(VALIDATOR, number(row.get("total")));
        let mut records = BTreeMap::from([(
            OTHER,
            EpochMinStake {
                current: 9,
                epoch_min: 9,
                last_epoch: 9,
            },
        )]);
        if row.get("record") != "-" {
            records.insert(USER, record(row.get("record")));
        }
        s.validator_delegators.insert(VALIDATOR, records);
    }
    s
}

/// The state the target leaves: `before` with the table's after values,
/// checking that `changed` names exactly the fields whose values differ.
fn expected(row: &Row, before: &DelegationState) -> DelegationState {
    use Field::*;
    let mut after = before.clone();
    after
        .user_balances
        .insert(USER, number(row.get("balance_after")));
    let (amount, when) = row.get("delegation_after").split_once('@').unwrap();
    let delegation = UserDelegation {
        amount: number(amount),
        locked_until: time(when, row.now()),
    };
    after
        .user_delegations
        .entry(USER)
        .or_default()
        .insert(VALIDATOR, delegation);
    after
        .validator_total_delegated
        .insert(VALIDATOR, number(row.get("total_after")));
    let rec = record(row.get("record_after"));
    after
        .validator_delegators
        .entry(VALIDATOR)
        .or_default()
        .insert(USER, rec);
    let (minimum, current) = row.get("active_after").split_once('/').unwrap();
    let active = ActiveValidatorStake {
        epoch_min_stake: number(minimum),
        current_stake: number(current),
    };
    after.active_stakes.insert(VALIDATOR, active);
    // 0x4225b6c: the model counts the 0xc3 values the target builds and drops.
    let calls = row.get("calls");
    after.add_overflow_alerts += calls.split(',').filter(|c| *c == "drop:0xc3").count() as u64;

    let user_map = before.user_delegations.get(&USER);
    let validator_map = before.validator_delegators.get(&VALIDATOR);
    let old = user_map.and_then(|m| m.get(&VALIDATOR));
    let old_rec = validator_map.and_then(|m| m.get(&USER));
    let old_active = before.active_stakes[&VALIDATOR];
    // A new outer row starts with an empty inner ring that grows to four
    // rows of 0x30 bytes.
    let grown = usize::from(user_map.is_none()) + usize::from(validator_map.is_none());
    assert_eq!(
        calls.split(',').filter(|c| *c == "alloc:0xc0").count(),
        grown,
        "{}: allocations",
        row.name()
    );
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
        (UserRing, user_map.is_none()),
        (UserKey, user_map.is_none()),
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
        (ValidatorRing, validator_map.is_none()),
        (ValidatorKey, validator_map.is_none()),
        (
            Total,
            before.validator_total_delegated.get(&VALIDATOR)
                != after.validator_total_delegated.get(&VALIDATOR),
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
        row.get("changed"),
        user_map.map(|_| usize::from(old.is_some())),
        validator_map.map(|_| usize::from(old_rec.is_some())),
    );
    assert_eq!(
        got,
        want,
        "{}: the target's changed bytes are not the fields the table updates",
        row.name()
    );
    after
}

#[test]
fn delegations_that_pass_the_balance_test_commit_without_refusal() {
    let mut lines = TABLE.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    assert_eq!(
        header.join(" "),
        "scenario chain no_lockup now balance pending amount delegation record total active \
         result reports calls debit_store balance_after delegation_after total_after \
         record_after active_after changed"
    );
    let (mut replayed, mut contract) = (0, 0);
    for line in lines {
        let row = Row {
            header: &header,
            fields: line.split('\t').collect(),
        };
        let name = row.name();
        assert_eq!(row.fields.len(), header.len(), "{name}");
        assert_eq!(row.get("result"), "0x1a2", "{name}");
        assert_eq!(row.get("debit_store"), "balance_row+0x18", "{name}");
        let before = state(&row);
        let target = expected(&row, &before);
        if name.starts_with("contract_") {
            // 0x4221f40 reached with a balance word below the amount: the
            // caller computes the available amount from that word, so the
            // model's `available_to_delegate` cannot exceed it.
            assert_eq!(row.get("reports"), "l1/src/qtys/impl_wei.rs:6:1/0");
            assert_eq!(row.get("balance_after"), "0");
            contract += 1;
            continue;
        }
        let mut s = before.clone();
        assert!(s.available_to_delegate(&USER) <= number(row.get("balance")));
        let mode = DelegationMode::Delegate {
            no_lockup: row.get("no_lockup") == "1",
        };
        let got = s
            .delegate_or_undelegate_at(
                chain(row.get("chain")),
                row.now(),
                USER,
                VALIDATOR,
                number(row.get("amount")),
                mode,
                None,
            )
            .map_err(|e| e.native_tag());
        assert_eq!(got, Ok(()), "{name}: the target returns 0x1a2");
        assert_eq!(s.user_balances, target.user_balances, "{name}: balance");
        assert_eq!(
            s.user_delegations, target.user_delegations,
            "{name}: delegations"
        );
        assert_eq!(
            s.validator_total_delegated, target.validator_total_delegated,
            "{name}: total"
        );
        assert_eq!(
            s.validator_delegators, target.validator_delegators,
            "{name}: records"
        );
        assert_eq!(
            s.active_stakes, target.active_stakes,
            "{name}: active stake"
        );
        assert_eq!(
            s.pending_withdrawals, target.pending_withdrawals,
            "{name}: pending"
        );
        assert_eq!(s.validators, target.validators, "{name}: validator flags");
        assert_eq!(s, target, "{name}: a field the target leaves unchanged");
        replayed += 1;
    }
    assert_eq!((replayed, contract), (26, 1));
}
