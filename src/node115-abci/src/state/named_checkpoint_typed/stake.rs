//! Exchange slots 9 and 10 in the named #115 checkpoint.
//!
//! See RE-009-node115-abci-stake-checkpoint for the two reader arms,
//! writer replays and failure cases. Validator keys in slot 9 are 32 bytes.
//! The validator and signer tables in slot 10 use 20-byte account keys.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::num::NonZeroU64;

use node115_checkpoint_clock_text::time_producer::DateTime;

use super::super::state_guards::{BucketGuard, GuardError, read_nonzero};
use super::super::state_maps::{UserMap, Wei};
use super::super::state_records::{User, Value, refuse_byte};
use super::super::state_scalars::{Cursor, ScalarError, Unexpected};
use super::super::state_trackers::Seconds;
use super::exchange::{Keys, named_record};
use super::locus::text;
use super::wire::{self, Encode, Writer};

/// The named writers use 0x followed by 64 lower-case digits for these
/// validator and proposal keys. They preserve every leading zero.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Key32(pub [u8; 32]);

impl Value for Key32 {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        let body = text(c)?.strip_prefix("0x").ok_or(GuardError::HexLength)?;
        if body.len() != 64 {
            return Err(GuardError::HexLength);
        }
        let digit = |i: usize, b: u8| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err(GuardError::HexChar(char::from(b), i)),
        };
        let mut key = [0; 32];
        for (i, pair) in body.as_bytes().chunks_exact(2).enumerate() {
            key[i] = (digit(2 * i, pair[0])? << 4) | digit(2 * i + 1, pair[1])?;
        }
        Ok(Self(key))
    }
}

impl Encode for Key32 {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        w.0.extend_from_slice(&[0xd9, 66, b'0', b'x']);
        for b in self.0 {
            w.0.push(DIGITS[(b >> 4) as usize]);
            w.0.push(DIGITS[(b & 15) as usize]);
        }
        Ok(())
    }
}

/// The epoch duration in slot 9 and both tracker periods in slot 10
/// reject zero even though their adjacent round numbers allow zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Period(pub NonZeroU64);

impl Value for Period {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        read_nonzero(c, byte).map(Self)
    }
}

impl Encode for Period {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        self.0.encode(w)
    }
}

named_record!(Staking {
    epoch_states: BTreeMap<u64, EpochState> = "epoch_states",
    active_epoch: u64 = "active_epoch",
    cur_epoch_state: EpochState = "cur_epoch_state",
    cur_epoch: u64 = "cur_epoch",
    epoch_duration_seconds: Period = "epoch_duration_seconds",
    allowed_validators: BTreeSet<Key32> = "allowed_validators",
});

named_record!(EpochState {
    validator_states: BTreeMap<Key32, ValidatorState> = "validator_states",
    start_time: DateTime = "start_time",
});

named_record!(ValidatorState {
    delegations: UserMap<Wei> = "delegations",
    hot_user: User = "hot_user",
    cold_user: User = "cold_user",
});

named_record!(CStaking {
    stakes: EpochTracker<ValidatorStakes> = "stakes",
    allowed_validators: BTreeSet<User> = "allowed_validators",
    allow_all_validators: bool = "allow_all_validators",
    broadcasters: BTreeSet<User> = "broadcasters",
    validator_to_profile: UserMap<ValidatorProfile> = "validator_to_profile",
    delegations: Delegations = "delegations",
    proposals: BTreeMap<Key32, Proposal> = "proposals",
    stakes_decay_bucket_guard: BucketGuard = "stakes_decay_bucket_guard",
    jailed_signers: EpochTracker<BTreeSet<User>> = "jailed_signers",
    jvt: JailVoteTracker = "jvt",
    jail_until: UserMap<DateTime> = "jail_until",
    signer_to_last_manual_unjail_time: UserMap<DateTime> = "signer_to_last_manual_unjail_time",
    retired_signers: UserMap<RetiredSigner> = "retired_signers",
    native_token_reserve: Option<Wei> = "native_token_reserve",
    stage_reward_bucket_guard: BucketGuard = "stage_reward_bucket_guard",
    validator_to_staged_rewards: UserMap<Wei> = "validator_to_staged_rewards",
    distribute_reward_bucket_guard: BucketGuard = "distribute_reward_bucket_guard",
    user_states: UserMap<UserState> = "user_states",
    pending_withdrawals: PendingWithdrawals = "pending_withdrawals",
    self_delegation_requirement: Wei = "self_delegation_requirement",
    disabled_validators: BTreeSet<User> = "disabled_validators",
    disabled_node_ips: BTreeSet<NodeIp> = "disabled_node_ips",
    validator_to_state: UserMap<CValidatorState> = "validator_to_state",
    lsc: DateTime = "lsc",
    gms: Seconds = "gms",
    vms: Seconds = "vms",
});

named_record!(EpochTracker<V = ValidatorStakes> {
    epoch_values: EpochValues<V> = "epoch_values",
    current: V = "current",
    period: Period = "period",
    n_keep: u64 = "n_keep",
    current_round: u64 = "current_round",
});

named_record!(EpochValues<V = ValidatorStakes> {
    initial_round: u64 = "initial_round",
    round_to_val: BTreeMap<u64, V> = "round_to_val",
});

named_record!(ValidatorStakes {
    max_n_validators: Option<u64> = "max_n_validators",
    validator_to_stake: UserMap<Stake> = "validator_to_stake",
    hv: BTreeSet<User> = "hv",
});

named_record!(Stake {
    e: Wei = "e",
    t: Wei = "t",
});

named_record!(ValidatorProfile {
    node_ip: NodeIp = "node_ip",
    name: String = "name",
    description: String = "description",
    delegations_disabled: bool = "delegations_disabled",
    commission_bps: u64 = "commission_bps",
    signer: User = "signer",
});

fn marker(c: &mut Cursor<'_>, expected: u8) -> Result<(), GuardError> {
    let found = c.take(1)?[0];
    if found != expected {
        return Err(ScalarError::Marker(found).into());
    }
    Ok(())
}

/// Profile and disabled IP records share the externally tagged Ip variant.
/// The four octets are MessagePack unsigned integers.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct NodeIp(pub Ipv4Addr);

impl Value for NodeIp {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        marker(c, 0x81)?;
        if text(c)? != "Ip" {
            return Err(GuardError::UnknownVariant);
        }
        marker(c, 0x94)?;
        let mut octets = [0; 4];
        for octet in &mut octets {
            let n = u64::read(c, None)?;
            *octet =
                u8::try_from(n).map_err(|_| ScalarError::InvalidValue(Unexpected::Unsigned(n)))?;
        }
        Ok(Self(Ipv4Addr::from(octets)))
    }
}

impl Encode for NodeIp {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.record([("Ip", &self.0.octets().map(u64::from))])
    }
}

named_record!(Delegations {
    user_to_delegations: UserMap<UserMap<UserDelegation>> = "user_to_delegations",
    validator_to_state: UserMap<DelegationState> = "validator_to_state",
});

named_record!(UserDelegation {
    time: DateTime = "t",
    wei: Wei = "w",
});

named_record!(DelegationState {
    total_delegated: Wei = "total_delegated",
    delegator_to_epoch_delegation: UserMap<EpochDelegation> = "delegator_to_epoch_delegation",
});

named_record!(EpochDelegation {
    current: Wei = "c",
    lazy_min: Wei = "m",
    lazy_epoch_round: u64 = "e",
});

named_record!(Proposal {
    title: String = "title",
    description: String = "description",
    end: DateTime = "end",
    votes: UserMap<Vote> = "votes",
    proposer: User = "proposer",
    quorum: u64 = "quorum",
    category: ProposalCategory = "category",
});

named_record!(Vote {
    choice: VoteChoice = "choice",
    weight: u64 = "weight",
});

macro_rules! text_variants {
    ($name:ident { $($variant:ident = $tag:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum $name { $($variant),+ }

        impl Value for $name {
            fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
                refuse_byte::<Self>(byte)?;
                match text(c)? {
                    $($tag => Ok(Self::$variant),)+
                    _ => Err(GuardError::UnknownVariant),
                }
            }
        }

        impl Encode for $name {
            fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
                w.text(match self { $(Self::$variant => $tag,)+ })
            }
        }
    };
}

text_variants!(VoteChoice { Yes = "yes", No = "no", Abstain = "abstain" });
text_variants!(ProposalCategory {
    Accelerated = "accelerated",
    Constitutional = "constitutional",
    Ecosystem = "ecosystem",
    Electoral = "electoral",
});

/// The supported hsc and hvs forms are each a fixed empty array.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EmptyArray;

impl Value for EmptyArray {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        marker(c, 0x90)?;
        Ok(Self)
    }
}

impl Encode for EmptyArray {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.array(0)
    }
}

/// Only nil occurs as the vts key. The table can contain at most one row.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Nil;

impl Value for Nil {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        marker(c, 0xc0)?;
        Ok(Self)
    }
}

impl Encode for Nil {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.nil()
    }
}

named_record!(JailVoteTracker {
    name: String = "name",
    hsc: EmptyArray = "hsc",
    i: UserMap<JailVoteState> = "i",
});

named_record!(JailVoteState {
    qst: JailQuorum = "qst",
    vts: BTreeMap<Nil, JailVoters> = "vts",
});

named_record!(JailVoters {
    vks: UserMap<DateTime> = "vks",
    hvs: EmptyArray = "hvs",
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JailQuorum {
    N,
    Q,
}

impl Value for JailQuorum {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        if c.bytes.get(c.at) == Some(&0x81) {
            marker(c, 0x81)?;
            if text(c)? == "Q" {
                Nil::read(c, None)?;
                return Ok(Self::Q);
            }
        } else if text(c)? == "N" {
            return Ok(Self::N);
        }
        Err(GuardError::UnknownVariant)
    }
}

impl Encode for JailQuorum {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        match self {
            Self::N => w.text("N"),
            Self::Q => w.record([("Q", &Nil)]),
        }
    }
}

named_record!(RetiredSigner {
    validator: User = "validator",
    last_epoch_round: u64 = "last_epoch_round",
});

named_record!(UserState {
    b: Wei = "b" or Wei(0),
    l: Option<DateTime> = "l" or None,
});

named_record!(PendingWithdrawals {
    queue: WithdrawalQueue = "queue",
    user_to_total_withdrawal: UserMap<TotalWithdrawal> = "user_to_total_withdrawal",
});

named_record!(Withdrawal {
    user: User = "user",
    wei: Wei = "wei",
});

named_record!(TotalWithdrawal {
    wei: Wei = "wei",
    n: u64 = "n",
});

/// The time keys increase strictly. Withdrawals sharing a key retain
/// their original sequence, even when the addresses descend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WithdrawalQueue(pub Vec<(DateTime, Vec<Withdrawal>)>);

impl WithdrawalQueue {
    fn ordered(&self) -> bool {
        self.0
            .iter()
            .map(|(t, _)| (t.date.packed >> 4, t.seconds_of_day, t.nanoseconds))
            .is_sorted_by(|x, y| x < y)
    }
}

impl Value for WithdrawalQueue {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        let queue = Self(Vec::read(c, byte)?);
        if !queue.ordered() {
            return Err(ScalarError::InvalidValue(Unexpected::Seq).into());
        }
        Ok(queue)
    }
}

impl Encode for WithdrawalQueue {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        if !self.ordered() {
            return Err(());
        }
        self.0.encode(w)
    }
}

named_record!(CValidatorState {
    register_time: DateTime = "register_time",
    last_signer_change_time: DateTime = "last_signer_change_time",
    delegations_blocked: bool = "delegations_blocked",
});

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! packet {
        ($name:literal) => {
            include_bytes!(concat!(
                "../../../../../research/work-items/RE-009-node115-abci-stake-checkpoint/",
                $name
            ))
        };
    }

    const STAKING: &[u8] = packet!("populated-9.rmp");
    const OTHER_STAKING: &[u8] = packet!("alternate-9.rmp");
    const CONSENSUS: &[u8] = packet!("populated-10.rmp");
    const OTHER_CONSENSUS: &[u8] = packet!("alternate-10.rmp");

    fn write(value: &impl Encode) -> Vec<u8> {
        let mut bytes = Vec::new();
        value.encode(&mut Writer(&mut bytes)).unwrap();
        bytes
    }

    fn read<T: Value + Encode>(bytes: &[u8]) -> T {
        let mut c = Cursor { bytes, at: 0 };
        let value = T::read(&mut c, None).unwrap();
        assert_eq!(c.at, bytes.len());
        assert_eq!(write(&value), bytes);
        value
    }

    #[test]
    fn bridge_epochs_and_validator_rows() {
        let slot: Staking = read(STAKING);
        assert_eq!((slot.active_epoch, slot.cur_epoch), (1, 257));
        assert_eq!(slot.epoch_duration_seconds.0.get(), u64::MAX);
        assert_eq!(
            slot.epoch_states.keys().copied().collect::<Vec<_>>(),
            [1, 256]
        );
        assert_eq!(slot.allowed_validators.first(), Some(&Key32([0; 32])));
        let row = &slot.epoch_states[&256].validator_states[&Key32([3; 32])];
        assert_eq!(
            row,
            &slot.cur_epoch_state.validator_states[&Key32([0xce; 32])]
        );
        assert_eq!(row.delegations[&User([7; 20])], Wei(u64::MAX));
        assert_eq!(
            (row.hot_user, row.cold_user),
            (User([8; 20]), User([6; 20]))
        );
        let alt: Staking = read(OTHER_STAKING);
        assert!(alt.epoch_states.is_empty() && alt.allowed_validators.is_empty());
        assert_eq!((alt.active_epoch, alt.cur_epoch), (0, u64::MAX));
        assert_eq!(alt.epoch_duration_seconds.0.get(), 1);
    }

    #[test]
    fn consensus_records_and_sparse_user_times() {
        let slot: CStaking = read(CONSENSUS);
        assert_eq!(&CONSENSUS[..3], &[0xde, 0, 26]);
        assert_eq!(slot.stakes.current.max_n_validators, Some(255));
        assert_eq!(
            slot.stakes.epoch_values.round_to_val[&2].max_n_validators,
            Some(0)
        );
        let user = |i| User([i; 20]);
        assert_eq!(
            slot.stakes.current.validator_to_stake[&user(4)].e,
            Wei(u64::MAX)
        );
        let profile = &slot.validator_to_profile[&user(1)];
        assert_eq!(profile.node_ip.0.octets(), [192, 0, 2, 17]);
        assert_eq!(profile.commission_bps, u64::MAX);
        assert_eq!(
            slot.delegations.user_to_delegations[&user(2)][&user(3)].wei,
            Wei(65536)
        );
        let state = &slot.jvt.i[&user(2)];
        assert_eq!(state.qst, JailQuorum::Q);
        assert_eq!(state.vts[&Nil].vks[&user(8)], slot.lsc);
        assert_eq!(slot.native_token_reserve, Some(Wei(256)));
        let queue = &slot.pending_withdrawals.queue.0;
        assert!(queue[0].1.is_empty());
        assert_eq!(queue[1].0, slot.lsc);
        assert_eq!((queue[1].1[0].user, queue[1].1[1].user), (user(6), user(2)));
        assert_eq!(
            slot.user_states[&user(1)],
            UserState {
                b: Wei(11),
                l: Some(slot.lsc)
            }
        );
        let alt: CStaking = read(OTHER_CONSENSUS);
        assert_eq!(alt.stakes.current.max_n_validators, None);
        assert_eq!(alt.native_token_reserve, None);
        assert_eq!(alt.jvt.i[&user(2)].qst, JailQuorum::N);
        assert_eq!((alt.gms.0, alt.vms.0), (1 << 63, 1));
        assert_eq!(
            alt.user_states[&user(7)],
            UserState {
                b: Wei(0),
                l: Some(alt.lsc)
            }
        );
        assert_eq!(
            alt.user_states[&user(8)],
            UserState {
                b: Wei(u64::MAX),
                l: None
            }
        );
        assert_eq!(alt.user_states[&user(9)], UserState { b: Wei(0), l: None });
        for (s, key, category, choice) in [
            (&slot, 11, ProposalCategory::Electoral, VoteChoice::Yes),
            (&slot, 6, ProposalCategory::Ecosystem, VoteChoice::No),
            (&alt, 4, ProposalCategory::Accelerated, VoteChoice::Abstain),
            (&alt, 2, ProposalCategory::Constitutional, VoteChoice::No),
        ] {
            let proposal = &s.proposals[&Key32([key; 32])];
            assert_eq!(proposal.category, category);
            assert_eq!(proposal.votes[&user(12)].choice, choice);
        }
    }

    fn hex(input: &str) -> Vec<u8> {
        assert!(input.len().is_multiple_of(2));
        (0..input.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&input[i..i + 2], 16).unwrap())
            .collect()
    }

    fn control<T: Value + Encode>(base: &[u8], bytes: &[u8], outcome: &str) {
        let mut c = Cursor { bytes, at: 0 };
        let result = T::read(&mut c, None);
        match outcome {
            "error" => assert!(result.is_err()),
            "changed" => {
                assert_ne!(bytes, base);
                assert_eq!(write(&result.unwrap()), bytes);
                assert_eq!(c.at, bytes.len());
            }
            "trailing" => {
                assert_eq!(write(&result.unwrap()), base);
                assert_eq!(c.at + 1, bytes.len());
            }
            // The strict frame rejects a noncanonical value at the first
            // unsupported spelling or by comparing the regenerated bytes.
            "normalize" => {
                if let Ok(value) = result {
                    assert_eq!(c.at, bytes.len());
                    assert_ne!(bytes, base);
                    assert_eq!(write(&value), base);
                }
            }
            _ => panic!("unknown control outcome"),
        }
    }

    #[test]
    fn interpreted_controls_and_independent_mutations() {
        let controls = std::str::from_utf8(packet!("controls.tsv")).unwrap();
        let mut count = 0;
        for line in controls.lines().skip(1) {
            let fields = line.split('\t').collect::<Vec<_>>();
            let [name, slot, case, result, at, before, after, _, _] = fields[..] else {
                panic!("control schema");
            };
            let base = match (name, slot) {
                ("populated", "9") => STAKING,
                ("alternate", "9") => OTHER_STAKING,
                ("populated", "10") => CONSENSUS,
                ("alternate", "10") => OTHER_CONSENSUS,
                _ => panic!("fixture name"),
            };
            let mut bytes = base.to_vec();
            let at = at.parse::<usize>().unwrap();
            let old = hex(before);
            assert_eq!(bytes[at..at + old.len()], old, "{case}");
            bytes.splice(at..at + old.len(), hex(after));
            if slot == "9" {
                control::<Staking>(base, &bytes, result);
            } else {
                control::<CStaking>(base, &bytes, result);
            }
            match case {
                "other-active-epoch" => {
                    let mut state: Staking = read(base);
                    state.active_epoch = 127;
                    assert_eq!(write(&state), bytes);
                }
                "two-profiles" => {
                    let mut state: CStaking = read(base);
                    state.validator_to_profile.insert(
                        User([0; 20]),
                        ValidatorProfile {
                            node_ip: NodeIp(Ipv4Addr::new(198, 51, 100, 1)),
                            name: "other".into(),
                            description: "two".into(),
                            delegations_disabled: false,
                            commission_bps: 254,
                            signer: User([4; 20]),
                        },
                    );
                    assert_eq!(write(&state), bytes);
                }
                "other-profile" => {
                    let mut state: CStaking = read(base);
                    state
                        .validator_to_profile
                        .get_mut(&User([1; 20]))
                        .unwrap()
                        .name = "peer".into();
                    assert_eq!(write(&state), bytes);
                }
                "other-jail-quorum" => {
                    let mut state: CStaking = read(base);
                    state.jvt.i.get_mut(&User([2; 20])).unwrap().qst = JailQuorum::N;
                    assert_eq!(write(&state), bytes);
                }
                _ => {}
            }
            count += 1;
        }
        assert_eq!(count, 29);
    }

    fn bad_inputs<T: Value>(good: &[u8]) {
        let mut wrong = Cursor {
            bytes: &[0xc3],
            at: 0,
        };
        assert!(T::read(&mut wrong, None).is_err());
        let mut c = Cursor { bytes: good, at: 0 };
        assert!(T::read(&mut c, Some(0)).is_err());
        for i in 0..good.len() {
            let mut c = Cursor {
                bytes: &good[..i],
                at: 0,
            };
            assert!(T::read(&mut c, None).is_err(), "accepted prefix {i}");
        }
    }

    #[test]
    fn wrong_types_and_all_strict_prefixes() {
        for bytes in [STAKING, OTHER_STAKING] {
            bad_inputs::<Staking>(bytes);
        }
        for bytes in [CONSENSUS, OTHER_CONSENSUS] {
            bad_inputs::<CStaking>(bytes);
        }
    }

    #[test]
    fn mutated_values_outside_writer_domain() {
        let mut slot: CStaking = read(CONSENSUS);
        slot.pending_withdrawals.queue.0.reverse();
        assert!(slot.encode(&mut Writer(&mut Vec::new())).is_err());
        slot.pending_withdrawals.queue.0.reverse();
        slot.gms = Seconds(f64::INFINITY.to_bits());
        assert!(slot.encode(&mut Writer(&mut Vec::new())).is_err());
    }
}
