//! RE-001 #3914. Node #115 tracker 0x28b02b0, through the exchange caller.
use exchange::{
    action_wire::user::nested::global::{GlobalVote, VoteKkk},
    global_vote::listed_addresses,
    orchestrator::Exchange,
};
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};

const CASES: &str =
    include_str!("../../../research/work-items/RE-001-i3914-exchange-vote-115/settings.txt");

#[test]
fn competing_settings_preserve_support_and_select_the_exact_payload() {
    let mut snapshots = SnapshotStore::new(11);
    snapshots.insert_snapshot(EpochSnapshot {
        epoch: 11,
        entries: [1, 2]
            .into_iter()
            .map(|id| ValidatorEntry {
                key: [id; 32],
                signer: [id; 20],
                stake: u64::from(3 - id),
                hot_address: [0; 20],
            })
            .collect(),
    });
    let modes = [
        VoteKkk::E,
        VoteKkk::N,
        VoteKkk::T,
        VoteKkk::M(0),
        VoteKkk::M(u64::MAX),
    ];
    let actions: Vec<_> = modes
        .iter()
        .cloned()
        .map(GlobalVote::kkk)
        .chain(modes.iter().cloned().map(GlobalVote::mmm))
        .collect();
    let mut ex = Exchange::new();
    let mut selected = [0; 10];
    let mut count = 0;
    for line in CASES.lines().skip(1) {
        let cols: Vec<_> = line.split_whitespace().collect();
        let [chain, step, voter, action, winner, support] = cols.as_slice() else {
            panic!("bad fixture {line}")
        };
        assert_eq!(step.parse::<usize>().unwrap(), count % 13);
        let chain = chain.parse::<u8>().unwrap();
        let listed = listed_addresses(chain)[0];
        let caller = match *voter {
            "1" => [1; 20],
            "2" => [2; 20],
            "3" => listed,
            _ => panic!("bad caller"),
        };
        let action = &actions[action.parse::<usize>().unwrap()];
        let winner = winner.parse::<i32>().unwrap();
        let mut seen = -1;
        let got = ex.vote_global(chain, &snapshots, caller, action, |state, chosen| {
            assert!(state.global_votes.is_empty());
            let index = actions.iter().position(|a| a == chosen).unwrap();
            selected[index] += 1;
            seen = index as i32;
            Ok(())
        });
        assert_eq!(got, Ok(winner >= 0), "{line}");
        assert_eq!(seen, winner, "{line}");
        let mut mask = String::new();
        for key in &actions {
            let bits = ex.global_votes.pending(key).unwrap().map_or(0, |s| {
                assert!(s.validators.iter().all(|v| *v == [1; 32] || *v == [2; 32]));
                assert!(s.listed.iter().all(|v| *v == listed));
                u8::from(s.validators.contains(&[1; 32]))
                    + 2 * u8::from(s.validators.contains(&[2; 32]))
                    + 4 * u8::from(s.listed.contains(&listed))
            });
            mask.push(char::from(b'0' + bits));
        }
        assert_eq!(&mask, support, "{line}");
        assert_eq!(
            ex.global_votes.proposals().count(),
            mask.matches(|c| c != '0').count()
        );
        count += 1;
    }
    assert_eq!(count, 520);
    assert_eq!(selected, [4; 10]);
}
