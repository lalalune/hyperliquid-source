//! Replays `oracle.tsv` of RE-011-i3917-bridge-reserve-vote: each row is one `fff` vote that
//! tools/x86_115.py ran through the three #115 handlers `0x28cd7a0`, `0x538cd30` and `0x5397b50`.

use action_wire::user::nested::global::{FffC, GlobalVote, VoteFff};
use exchange::{global_actions::GlobalActionError, orchestrator::Exchange};

const ORACLE: &str = include_str!("../../../research/work-items/RE-011-i3917-bridge-reserve-vote/oracle.tsv");

fn pair(cell: &str) -> Option<(u64, u64)> {
    cell.split_once(':').map(|(i, a)| (i.parse().unwrap(), a.parse().unwrap()))
}

#[test]
fn reserve_votes_leave_the_state_of_115() {
    let (mut rows, mut accepted) = (0, 0);
    for line in ORACLE.lines().skip(1) {
        let cells: Vec<&str> = line.split('\t').collect();
        let [before, vote, status, detail, after] = cells[..] else { panic!("{line}") };
        let mut exchange = Exchange::new();
        exchange.global_settings.bridge_reserve = pair(before);
        let vote = pair(vote).map_or(VoteFff::B, |(i, a)| VoteFff::C(FffC { i, a }));
        let got = match exchange.apply_global(0, &GlobalVote::fff(vote), |_| panic!("unexpected name lookup")) {
            Ok(()) => (0x1a2, None),
            Err(GlobalActionError::Rejected { status, detail }) => (status, detail),
            Err(other) => panic!("{line}: {other:?}"),
        };
        assert_eq!(format!("{:x}", got.0), status, "{line}");
        assert_eq!(got.1, detail.parse().ok(), "{line}");
        assert_eq!(exchange.global_settings.bridge_reserve, pair(after), "{line}");
        rows += 1;
        accepted += u32::from(got.0 == 0x1a2);
    }
    assert_eq!((rows, accepted), (164, 32));
}
