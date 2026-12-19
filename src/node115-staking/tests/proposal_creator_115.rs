//! Replays RE-010-node115-gov-propose-creator/cases.tsv (the #115 proposal creator 0x3c348b0
//! interpreted on its own bytes) through `GovernanceState::propose`: reply tag, stored end time
//! (including chrono's fallback 0x4679d0 when the end overflows the last date) and quorum.

use node115_staking::{
    Address, GovernanceState, JailingTime, PROPOSAL_END_FALLBACK, ProposalId, ProposalKind,
    StakingChain,
};

const CASES: &str =
    include_str!("../../../research/work-items/RE-010-node115-gov-propose-creator/cases.tsv");
const CALLER: Address = [1; 20];
const OTHER: Address = [3; 20];
const ID: ProposalId = [7; 32];
const KINDS: [ProposalKind; 4] = [
    ProposalKind::Kind0,
    ProposalKind::Kind1,
    ProposalKind::Kind2,
    ProposalKind::Kind3,
];
const CHAINS: [StakingChain; 4] = [
    StakingChain::Local,
    StakingChain::Sandbox,
    StakingChain::Testnet,
    StakingChain::Mainnet,
];

fn time(s: &str) -> JailingTime {
    let p: Vec<&str> = s.split('/').collect();
    JailingTime::new(
        p[0].parse().unwrap(),
        p[1].parse().unwrap(),
        p[2].parse().unwrap(),
    )
}

#[test]
fn propose_stores_what_the_interpreted_creator_stores() {
    assert_eq!(
        PROPOSAL_END_FALLBACK,
        JailingTime::new(95_745_399, 86_399, 999_999_999)
    );
    let mut lines = CASES.lines();
    assert!(
        lines
            .next()
            .unwrap()
            .starts_with("scenario\tmode\tcategory\t")
    );
    let (mut checked, mut clamped) = (0, 0);
    for line in lines {
        let c: Vec<&str> = line.split('\t').collect();
        if c[10].starts_with("panic@") {
            continue; // count above the map length: an unreachable `filter(..).count()` bound
        }
        let kind = KINDS[c[2].parse::<usize>().unwrap()];
        let mut state = GovernanceState::new();
        let seed = |state: &mut GovernanceState, id: ProposalId, proposer: Address| {
            state.proposals.insert(
                id,
                node115_staking::GovernanceProposal {
                    proposer,
                    title: "t".into(),
                    description: "d".into(),
                    end_time: JailingTime::new(1, 0, 0),
                    votes: Default::default(),
                    quorum: 0,
                    kind,
                },
            );
        };
        if c[7].ends_with("hit") {
            seed(&mut state, ID, OTHER);
        }
        for i in 0..c[8].parse::<u8>().unwrap() {
            seed(&mut state, [0x40 + i; 32], CALLER);
        }
        let now = time(c[9]);
        let got = state.propose(
            CHAINS[c[1].parse::<usize>().unwrap()],
            now,
            ID,
            CALLER,
            "t".repeat(c[3].parse().unwrap()),
            "d".repeat(c[4].parse().unwrap()),
            c[5].parse().unwrap(),
            c[6].parse().unwrap(),
            kind,
        );
        let tag = u16::from_str_radix(c[10].trim_start_matches("0x"), 16).unwrap();
        match got {
            Ok(end) => {
                assert_eq!(tag, 0x1a2, "{}", c[0]);
                let r: std::collections::BTreeMap<&str, &str> = c[14]
                    .split(',')
                    .map(|kv| kv.split_once('=').unwrap())
                    .collect();
                assert_eq!(end, time(r["end"]), "{}", c[0]);
                let stored = &state.proposals[&ID];
                assert_eq!(stored.end_time, end, "{}", c[0]);
                assert_eq!(
                    stored.quorum,
                    r["quorum"].parse::<u64>().unwrap(),
                    "{}",
                    c[0]
                );
                assert_eq!(
                    stored.kind as u8,
                    r["category"].parse::<u8>().unwrap(),
                    "{}",
                    c[0]
                );
                clamped += usize::from(end == PROPOSAL_END_FALLBACK);
            }
            Err(e) => assert_eq!(e.native_tag(), tag, "{}", c[0]),
        }
        checked += 1;
    }
    assert_eq!(checked, 54);
    assert!(clamped >= 2, "fallback rows {clamped}");
}
