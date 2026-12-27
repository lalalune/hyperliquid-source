// SPDX-License-Identifier: MIT
//! RE-009 #3923. `VoteGlobalAction` with the choice `XX` in blocks: a new share of the signers for
//! the tracker `v` decides open votes of `validatorL1Vote`. Every row of
//! RE-009-i3923-hard-policy-recheck-apply-115 is one interpreted run of #115 from its handler to
//! its return, and the block has to leave the same state.
use super::*;
use crate::engine::deployment_tests::l1_votes::ledgers_with_a_dex;
use crate::l1_validators::{Profile, ValidatorStore};
use action_wire::user::nested::global::{GlobalVote, UpperXx};
use action_wire::user::nested::outcome::ValidatorL1Vote;
use dex_registry::disabled_state_codec::DisabledState;
use dex_registry::schema::DexMetadata;
use exchange::global_vote::listed_addresses;
use node115_staking::delegation::ActiveValidatorStake;
use node115_staking::snapshot_publication::{Member, Moment, Snapshot};
use node115_staking::validator_lifecycle::{RegisteredValidator, ValidatorProfileInput};

const WEEK: u64 = 7 * 86_400_000;
/// The signer whose stake decides, next to an address of the list.
const VOTER: Address = [0xd0; 20];

/// `a0` to `a9`, in this order.
fn user(name: &str) -> Address {
    [0x20 + name.strip_prefix('a').unwrap().parse::<u8>().unwrap(); 20]
}

fn list(text: &str) -> impl Iterator<Item = &str> {
    text.split(',').filter(|part| *part != "-")
}

fn users(text: &str) -> BTreeSet<Address> {
    list(text).map(user).collect()
}

fn names(text: &str) -> BTreeMap<String, Address> {
    list(text).map(|row| row.split_once('=').unwrap()).map(|(name, of)| (name.to_owned(), user(of))).collect()
}

fn l1_vote(key: &str) -> l1_votes::Request {
    let (kind, rest) = key.split_once(':').unwrap();
    let pair = || rest.rsplit_once(':').unwrap();
    let vote = match kind {
        "D" => ValidatorL1Vote::D(rest),
        "Q" => ValidatorL1Vote::Q(user(pair().0), pair().1 == "1"),
        "C" => ValidatorL1Vote::C(pair().0, user(pair().1)),
        "P" => ValidatorL1Vote::P(pair().0, pair().1 == "1"),
        _ => panic!("{key}"),
    };
    l1_votes::Request::decode(&NestedAction::ValidatorL1Vote(vote).encode(ContainerMode::Map).unwrap()).unwrap()
}

fn policy(n: XxName, q: &str, i: &str) -> Option<Choice> {
    Choice::decode(&GlobalVote::XX(UpperXx { n, q, i }).encode(ContainerMode::Map).unwrap())
}

/// Validators a0 to a3 with stakes of 10, 20, 30 and 40.
fn install(ledgers: &mut Ledgers) {
    let (validators, delegations) = (&mut ledgers.validators, &mut ledgers.delegations);
    validators.permissionless = true;
    validators.validators.clear();
    delegations.active_stakes.clear();
    for n in 0..4u8 {
        let (signer, stake) = (user(&format!("a{n}")), 10 * (u64::from(n) + 1));
        let profile = ValidatorProfileInput {
            node_ip: [8, 8, 8, n],
            name: "name".into(),
            description: String::new(),
            commission_bps: 500,
            disable_delegations: false,
            signer,
        };
        let at = JailingTime::new(739_000, 0, 0);
        let row = RegisteredValidator { profile, registered_at: at, last_signer_or_ip_change: at, total_delegated: stake };
        validators.validators.insert(signer, row);
        delegations.active_stakes.insert(signer, ActiveValidatorStake { epoch_min_stake: stake, current_stake: stake });
    }
    let moment = Moment { packed_date: 0, seconds: 0, nanos: 0 };
    let other = Profile { cold: VOTER, stakes: [(VOTER, 100)].into() };
    let members: BTreeMap<_, _> = [([1; 32], Member { signer: VOTER, other })].into();
    ledgers.l1_validators.store = Some(ValidatorStore {
        history: [(0, Snapshot { members: members.clone(), moment })].into(),
        active: members,
        moment,
        period: 86_400.try_into().unwrap(),
        selected_epoch: 0,
        next_epoch: 1,
    });
}

fn dex(ledgers: &Ledgers) -> (BTreeSet<u64>, DisabledState) {
    let dex = ledgers.deployment.as_ref().unwrap().dex("xyz").unwrap();
    let DexMetadata::Hip3 { state, .. } = &dex.metadata else { unreachable!() };
    (dex.clearinghouse.halted().iter().copied().collect(), state.disabled_state)
}

fn reservations(ledgers: &mut Ledgers) -> &mut BTreeMap<String, Address> {
    &mut ledgers.deployment.as_mut().unwrap().spot_tokens.as_mut().unwrap().reservations
}

fn finished(ledgers: &Ledgers) -> Vec<bool> {
    ledgers.l1_votes.as_ref().unwrap().tracked().map(|(_, finished)| finished).collect()
}

#[test]
fn a_new_policy_changes_the_state_as_in_the_interpreted_node() {
    let table =
        include_str!("../../../../../research/work-items/RE-009-i3923-hard-policy-recheck-apply-115/oracle.tsv");
    let start = START + WEEK;
    let (now, mut total) = (start + WEEK, 0);
    let fixture = ledgers_with_a_dex("hard-policy").encode();
    for line in table.lines().skip(1) {
        let row: [&str; 17] = line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let [_, q, i, signers, enabled, off, known, restricted, votes, reply, fraction, decided, _, halts, off_after, known_after, restricted_after] =
            row;
        let mut ledgers = Ledgers::decode(ChainName::Testnet, &fixture).unwrap();
        install(&mut ledgers);
        ledgers.l1_votes = Some(L1Votes::new(1.0, true, BucketGuard::new(3_600_000)));
        ledgers.l1_validators.members = users(signers);

        // A vote expires seven days after its first voter.
        let votes: Vec<_> = votes.split(' ').filter(|vote| *vote != "-").map(|vote| {
            let [key, voters, expiry, finished]: [&str; 4] = vote.split('@').collect::<Vec<_>>().try_into().unwrap();
            let at = match expiry { "earlier_nano" => start - 1, "equal" => start, "later" => start + 1, _ => panic!() };
            (key, voters, at, finished == "1")
        }).collect();
        for at in [start - 1, start, start + 1] {
            let cast = |(n, (key, voters, _, _)): (usize, &(&'static str, &'static str, u64, bool))| {
                list(voters).map(|voter| (user(voter), start + n as u64, Step::L1Vote(l1_vote(key)))).collect::<Vec<_>>()
            };
            let rows: Vec<_> = votes.iter().enumerate().filter(|(_, vote)| vote.2 == at).flat_map(cast).collect();
            let count = rows.len();
            assert_eq!(super::at(&mut ledgers, at, rows), vec![APPLIED; count], "{line}");
        }
        assert!(!finished(&ledgers).contains(&true), "{line}");
        // hl-node keeps no vote without a voter; #115 leaves such a row alone.
        let kept: Vec<_> = (0..).zip(&votes).filter(|(_, vote)| vote.1 != "-").map(|(at, _)| at).collect();
        let tracker = ledgers.l1_votes.as_mut().unwrap().tracker_mut();
        for (entry, vote) in tracker.tracked.values_mut().zip(votes.iter().filter(|vote| vote.1 != "-")) {
            entry.finished = vote.3;
        }
        tracker.enabled = enabled == "1";
        ledgers.restricted = users(restricted);
        *reservations(&mut ledgers) = names(known);
        let state = |code| match code { "0" => DisabledState::Na, "2" => DisabledState::ValidatorDisabled, _ => panic!() };
        let row = ledgers.deployment.as_mut().unwrap().row_for_test("xyz");
        let DexMetadata::Hip3 { state: xyz, .. } = &mut row.metadata else { unreachable!() };
        xyz.disabled_state = state(off);

        // The stake alone does not decide, so nothing changes yet.
        let choice = policy(XxName::V, q, if i == "-" { "" } else { i }).unwrap();
        let before = (finished(&ledgers), ledgers.l1_votes.clone());
        assert_eq!(super::at(&mut ledgers, now - 1, vec![(VOTER, now, Step::VoteGlobal(choice.clone()))]), [APPLIED]);
        assert_eq!(ledgers.l1_votes, before.1);
        let mut ledgers = Ledgers::decode(ChainName::Testnet, &ledgers.encode()).unwrap();
        let listed = listed_addresses(ChainName::Testnet as u8)[0];
        let expected = match reply { "0x1a2" => APPLIED, tag => ActionResult::Rejected(u16::from_str_radix(&tag[2..], 16).unwrap()) };
        assert_eq!(super::at(&mut ledgers, now, vec![(listed, now, Step::VoteGlobal(choice))]), [expected.clone()], "{line}");

        if expected == APPLIED {
            let bits = u64::from_str_radix(fraction, 16).unwrap();
            let tracker = ledgers.l1_votes.as_mut().unwrap().tracker_mut();
            assert_eq!(tracker.signer_fraction.to_bits(), bits, "{line}");
            assert!(tracker.tracked.values().all(|vote| vote.signer_fraction.to_bits() == bits));
        } else {
            assert_eq!(ledgers.l1_votes, before.1, "{line}");
        }
        let newly: Vec<usize> =
            finished(&ledgers).iter().zip(before.0).zip(kept).filter(|((after, before), _)| **after && !before).map(|(_, at)| at).collect();
        assert_eq!(newly, list(decided).map(|at| at.parse::<usize>().unwrap()).collect::<Vec<_>>(), "{line}");
        let halted = list(halts).map(|asset| asset.parse().unwrap()).collect();
        assert_eq!(dex(&ledgers), (halted, state(off_after)), "{line}");
        assert_eq!(*reservations(&mut ledgers), names(known_after), "{line}");
        assert_eq!(ledgers.restricted, users(restricted_after), "{line}");
        total += newly.len();
    }
    assert_eq!((table.lines().count(), total), (35, 73));
}

#[test]
fn a_policy_for_a_tracker_that_is_not_known_refuses_the_block() {
    for n in [XxName::L, XxName::A] {
        assert_eq!(policy(n, "0.5", "1"), None);
    }
    // Without the state of the L1 votes only the vote that decides is refused.
    let mut ledgers = Ledgers::new(ChainName::Testnet);
    install(&mut ledgers);
    let step = || Step::VoteGlobal(policy(XxName::V, "0.5", "1").unwrap());
    assert_eq!(at(&mut ledgers, START, vec![(VOTER, START, step())]), [APPLIED]);
    let listed = listed_addresses(ChainName::Testnet as u8)[0];
    assert!(try_at(&mut ledgers, START + 1, vec![(listed, START, step())]).is_err());
}

/// The rule itself is replayed in `l1_validators`; here a signed-off policy reaches it.
#[test]
fn a_policy_for_deposits_credits_the_open_ones() {
    let mut ledgers = traded();
    install(&mut ledgers);
    ledgers.l1_validators.members = [[0x51; 20]].into();
    ledgers.bridge.eth_id_to_deposit_votes.member_fraction = 0.5;
    let deposit = action_wire::user::nested::DepositVote {
        user: USER,
        usd: 6_000_000,
        eth_id: action_wire::user::nested::EthId {
            b: 9,
            t: 5,
            event: action_wire::user::nested::EthEvent::Deposit,
            i: 1,
            hash: [9; 32],
        },
    };
    let vote = Step::DepositVote(l1_validators::Request { vote: deposit, by_member: false });
    let step = || Step::VoteGlobal(policy(XxName::D, "0", "2.5").unwrap());
    let listed = listed_addresses(ChainName::Testnet as u8)[0];
    let paid = |ledgers: &Ledgers| ledgers.perps.balances.get(&USER).copied().unwrap_or(0);
    let before = paid(&ledgers);
    let rows = vec![(VOTER, START, vote), (VOTER, START + 1, step())];
    assert_eq!(at(&mut ledgers, START, rows), [APPLIED, APPLIED]);
    assert_eq!((paid(&ledgers), ledgers.bridge.bal), (before, 0));
    assert_eq!(at(&mut ledgers, START + 1, vec![(listed, START, step())]), [APPLIED]);
    assert_eq!((paid(&ledgers), ledgers.bridge.bal), (before + 6_000_000, 6_000_000));
    let votes = &ledgers.bridge.eth_id_to_deposit_votes;
    assert_eq!((votes.member_fraction, votes.hsc_i), (0.0, 2.5));
}
