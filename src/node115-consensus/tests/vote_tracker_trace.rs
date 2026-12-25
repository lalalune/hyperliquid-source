//! Replays the vote trace of node #115's own bytes
//! (`research/work-items/RE-008-node115-vote-signature-tracker/trace.tsv`) on the vote collection,
//! and drives whole votes through admission, collection and QC processing.
use node115_consensus::{
    AdmissionPrimitives, Certificate, Context, HotStuffVoteState, ProposerProvider, RoundState,
    StakeSetProvider, VoteSigningPayload,
    admission::vote::{SignedVote, VoteAdmissionError},
    nested_certificate::{
        sigmap::{SigMap, Signature},
        signer::{SignaturePrimitives, VoteFrame},
        stake::{StakeMap, StakeSet},
    },
    round_progression::{Address, PackedDateTime},
    voting::vote_tracker::{VoteItem, VoteTracker},
};
use std::collections::BTreeMap;

const TRACE: &str =
    include_str!("../../../research/work-items/RE-008-node115-vote-signature-tracker/trace.tsv");
const PAIR: [u64; 2] = [0x1111, 0];
const CLOCK: PackedDateTime = (0xfd_55ea, 100, 0);

fn addr(i: u16) -> Address {
    let mut key = [0x77; 20];
    key[0] = 0xa0 + (i >> 8) as u8;
    key[1] = i as u8;
    key
}

fn index(key: &Address) -> u16 {
    u16::from(key[0] - 0xa0) << 8 | u16::from(key[1])
}

fn signature(voter: u16, n: u8) -> Signature {
    let mut sig = [0x55; 65];
    sig[..2].copy_from_slice(&voter.to_le_bytes());
    sig[2] = n;
    sig
}

fn hash(label: &str) -> [u8; 32] {
    let mut out = [0; 32];
    out[..label.len()].copy_from_slice(label.as_bytes());
    out
}

fn label(hash: &[u8; 32]) -> &str {
    std::str::from_utf8(hash).unwrap().trim_end_matches('\0')
}

struct Stakes(Option<StakeSet>);
impl StakeSetProvider for Stakes {
    fn stake_set(&self, _: &Context, _: u64) -> Option<&StakeSet> {
        self.0.as_ref()
    }
}

fn stake_set(stakes: impl IntoIterator<Item = (u16, u64)>, validators: &[u16]) -> StakeSet {
    StakeSet {
        stakes: StakeMap::tree(stakes.into_iter().map(|(i, stake)| (addr(i), stake))),
        validators: validators.iter().map(|&i| addr(i)).collect(),
        validator_count: validators.len() as u64,
    }
}

fn signed(round: u64, block: &str, parent: u64, set: u64, voter: u16, n: u8) -> SignedVote {
    SignedVote {
        vote: VoteSigningPayload {
            voter: addr(voter),
            hardfork_version: PAIR[0],
            hardfork_round: PAIR[1],
            round,
            parent_round: parent,
            validator_set_round: set,
            block_hash: hash(block),
        },
        signature: signature(voter, n),
    }
}

fn show<'a>(rows: impl IntoIterator<Item = (&'a Address, &'a Signature)>) -> String {
    let mut runs: Vec<(u16, u16, u8)> = Vec::new();
    for (key, sig) in rows {
        let (i, n) = (index(key), sig[2]);
        assert_eq!(*sig, signature(i, n));
        match runs.last_mut() {
            Some(run) if run.1 + 1 == i && run.2 == n => run.1 = i,
            _ => runs.push((i, i, n)),
        }
    }
    let cells: Vec<String> = runs
        .iter()
        .map(|&(a, b, n)| {
            if a == b {
                format!("{a}/{n}")
            } else {
                format!("{a}-{b}/{n}")
            }
        })
        .collect();
    if cells.is_empty() {
        "-".into()
    } else {
        cells.join(",")
    }
}

fn show_item(item: &VoteItem) -> String {
    format!(
        "{}/{}/{}",
        label(&item.block_hash),
        item.parent_round,
        item.validator_set_round
    )
}

fn show_rounds(tracker: &VoteTracker) -> String {
    let rows: Vec<String> = tracker
        .rounds
        .iter()
        .map(|(round, votes)| {
            let items: Vec<String> = votes
                .items
                .iter()
                .map(|(item, v)| {
                    format!(
                        "{}[{}|{}]",
                        show_item(item),
                        show(&v.stakers),
                        show(&v.validators)
                    )
                })
                .collect();
            let decided = votes.decided.as_ref().map_or("-".into(), show_item);
            format!("{round}={decided}{{{}}}", items.join(" "))
        })
        .collect();
    let (Some(first), Some(last)) = (tracker.rounds.keys().next(), tracker.rounds.keys().last())
    else {
        return "-".into();
    };
    if rows.len() <= 8 {
        return rows.join(";");
    }
    let fnv = rows
        .join("\n")
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325_u64, |value, byte| {
            (value ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
        });
    format!("{} rounds {first}..{last} fnv {fnv:016x}", rows.len())
}

fn show_signers(rows: &BTreeMap<Address, u64>) -> String {
    let cells: Vec<String> = rows
        .iter()
        .map(|(k, round)| format!("{}:{round}", index(k)))
        .collect();
    match cells.len() {
        0 => "-".into(),
        1..=8 => cells.join(","),
        n => format!("{n} rows {}..{}", cells[0], cells[n - 1]),
    }
}

fn show_times(state: &HotStuffVoteState) -> String {
    let order = &state.qc_times.order;
    assert_eq!(order.len(), state.qc_times.rows.len());
    assert!(state.qc_times.rows.values().all(|&time| time == CLOCK));
    match order.len() {
        0 => "-".into(),
        1..=6 => order
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(","),
        n => format!("{n} rounds {}..{}", order[0], order[n - 1]),
    }
}

fn list<T: std::str::FromStr>(text: &str) -> Vec<T>
where
    T::Err: std::fmt::Debug,
{
    text.split(',').map(|cell| cell.parse().unwrap()).collect()
}

fn parse_stakes(text: &str) -> StakeSet {
    let parts: Vec<&str> = text
        .split(';')
        .map(|part| part.split_once('=').unwrap().1)
        .collect();
    let rows = parts[0].split(',').map(|cell| {
        let (i, stake) = cell.split_once(':').unwrap();
        (i.parse().unwrap(), stake.parse().unwrap())
    });
    stake_set(rows, &list(parts[1]))
}

#[test]
fn target_vote_trace_matches() {
    let mut lines = TRACE.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    assert_eq!(
        header,
        [
            "id",
            "step",
            "input",
            "effects",
            "floor",
            "form",
            "rounds",
            "signer_rounds",
            "qc_times"
        ]
    );
    let context = Context {
        pair: PAIR,
        quorum_fraction_bits: 0,
    };
    let mut state = HotStuffVoteState::default();
    let mut rounds = RoundState::<Certificate>::new([1; 20], 1);
    let mut stakes = Stakes(None);
    let mut hidden = None;
    let mut advances = true;
    let mut votes = 0;
    for line in lines {
        let row: Vec<&str> = line.split('\t').collect();
        let (id, input) = (row[0], row[2]);
        let cells: Vec<&str> = input.split('/').collect();
        match row[1] {
            "config" => {
                stakes = Stakes(Some(parse_stakes(input)));
                state = HotStuffVoteState::default();
                let (_, fraction) = input.split_once("fraction=").unwrap();
                state.vote_tracker.count_fraction = fraction.parse().unwrap();
                rounds = RoundState::new([1; 20], 1);
                rounds.clock = CLOCK;
                advances = true;
            }
            "stakes" => stakes = Stakes(Some(parse_stakes(input))),
            "seed" => {
                let [voter, first, count, decided] = list::<u64>(&input.replace('/', ","))[..]
                else {
                    panic!("{id}")
                };
                let key = addr(voter as u16);
                for i in 0..count {
                    let item = VoteItem {
                        block_hash: hash("s"),
                        parent_round: first + i - 1,
                        validator_set_round: 0,
                    };
                    let entry = state.vote_tracker.rounds.entry(first + i).or_default();
                    entry.decided = (i < decided).then_some(item);
                    let maps = entry.items.entry(item).or_default();
                    maps.stakers.insert(key, signature(voter as u16, 0));
                    maps.validators.insert(key, signature(voter as u16, 0));
                }
            }
            "set" => match input.split_once('=').unwrap() {
                ("round", value) => rounds.round = value.parse().unwrap(),
                ("voted", value) => rounds.last_voted_round = value.parse().unwrap(),
                ("missing", "1") => hidden = stakes.0.take(),
                ("missing", _) => stakes.0 = hidden.take(),
                ("advances", value) => advances = value == "1",
                other => panic!("{id}: {other:?}"),
            },
            "vote" => {
                votes += 1;
                let number = |i: usize| cells[i].parse::<u64>().unwrap();
                let vote = signed(
                    number(0),
                    cells[1],
                    number(2),
                    number(3),
                    number(4) as u16,
                    number(5) as u8,
                );
                let qc =
                    state.record_admitted_vote(&rounds, &vote, cells[6] == "1", &context, &stakes);
                // The stake lookup, the lazy log static and the dropped lookup error are not
                // results of the model.
                let mut effects: Vec<&str> = row[3]
                    .split(';')
                    .filter(|e| !e.starts_with("stakes:") && !e.starts_with("drop_error:"))
                    .filter(|e| !matches!(*e, "lazy" | "-"))
                    .collect();
                if effects.last() == Some(&"propose") {
                    assert!(advances, "{id}");
                    effects.pop();
                } else {
                    assert!(effects.is_empty() || !advances, "{id}");
                }
                let shown: Vec<String> = qc
                    .iter()
                    .map(|qc| {
                        assert_eq!(qc.pair, PAIR);
                        assert_eq!(matches!(qc.sigs, SigMap::Tree(_)), qc.sigs.len() > 64);
                        let sigs = show(qc.sigs.entries());
                        format!(
                            "qc:{}:{}:{}:{}:{sigs}",
                            qc.f30,
                            qc.f38,
                            qc.f40,
                            label(&qc.hash)
                        )
                    })
                    .collect();
                assert_eq!(shown, effects, "{id}: QC");
            }
            other => panic!("{id}: {other}"),
        }
        let floor = state
            .vote_tracker
            .floor
            .map_or("-".into(), |floor| floor.to_string());
        assert_eq!(floor, row[4], "{id}: floor");
        assert_eq!(show_rounds(&state.vote_tracker), row[6], "{id}: rounds");
        assert_eq!(
            show_signers(&state.signer_rounds),
            row[7],
            "{id}: signer rounds"
        );
        assert_eq!(show_times(&state), row[8], "{id}: QC times");
    }
    assert_eq!(votes, 498);
}

/// Accepts a signature made by [`signature`] for the voter it names; no key is involved.
struct Named;
impl SignaturePrimitives for Named {
    fn digest(&self, _: u64, _: &VoteFrame) -> [u8; 32] {
        [0; 32]
    }
    fn recover(&self, signature: &Signature, _: &[u8; 32]) -> Option<Address> {
        Some(addr(u16::from_le_bytes([signature[0], signature[1]])))
    }
}
impl AdmissionPrimitives for Named {
    fn digest_payload(&self, _: u64, _: &[u8]) -> [u8; 32] {
        [0; 32]
    }
}

struct Nobody;
impl ProposerProvider for Nobody {
    fn proposer_for_round(&self, _: u64) -> Option<Address> {
        None
    }
}

#[test]
fn whole_votes_form_a_qc_advance_the_round_and_stay_acceptable_for_20_ms() {
    let context = Context {
        pair: PAIR,
        quorum_fraction_bits: 0,
    };
    let stakes = Stakes(Some(stake_set((1..=4).map(|i| (i, 25)), &[1, 2, 3, 4])));
    let mut state = HotStuffVoteState::default();
    let mut rounds = RoundState::<Certificate>::new([1; 20], 5);
    rounds.clock = CLOCK;
    let mut handle = |state: &mut HotStuffVoteState, rounds: &mut RoundState<Certificate>, vote| {
        state.handle_signed_vote(rounds, vote, &context, &stakes, &Named, &Nobody)
    };

    // Admission failures leave no trace.
    let mut forged = signed(5, "b", 4, 0, 1, 0);
    forged.signature = signature(2, 0);
    assert_eq!(
        handle(&mut state, &mut rounds, forged),
        Err(VoteAdmissionError::InvalidSigner)
    );
    assert!(state.vote_tracker.rounds.is_empty() && state.signer_rounds.is_empty());

    for voter in [1, 2] {
        assert_eq!(
            handle(&mut state, &mut rounds, signed(5, "b", 4, 0, voter, 0)),
            Ok(None)
        );
    }
    let outcome = handle(&mut state, &mut rounds, signed(5, "b", 4, 0, 3, 0))
        .unwrap()
        .unwrap();
    assert!(outcome.updated_highest_qc && outcome.advance.advanced);
    assert_eq!((rounds.round, state.qc_times.rows[&5]), (6, CLOCK));
    let qc = state.highest_certificate().unwrap();
    assert_eq!(
        (qc.f30, qc.f38, qc.hash, qc.sigs.len()),
        (5, 4, hash("b"), 3)
    );

    // The fourth vote is stale by round, but accepted within 20 ms of the QC.
    rounds.clock.2 += 19_999_999;
    assert_eq!(
        handle(&mut state, &mut rounds, signed(5, "b", 4, 0, 4, 0)),
        Ok(None)
    );
    let stored = |state: &HotStuffVoteState| {
        state.vote_tracker.rounds[&5]
            .items
            .values()
            .map(|v| v.stakers.len())
            .sum::<usize>()
    };
    assert_eq!(stored(&state), 4);
    rounds.clock.2 += 1;
    assert_eq!(
        handle(&mut state, &mut rounds, signed(5, "b", 4, 0, 4, 1)),
        Ok(None)
    );
    let votes = state.vote_tracker.rounds[&5].items.values().next().unwrap();
    assert_eq!(
        votes.stakers[&addr(4)],
        signature(4, 0),
        "the late signature is not stored"
    );
}
