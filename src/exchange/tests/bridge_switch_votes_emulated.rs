//! Replays `oracle.tsv` of RE-011-i3917-bridge-switch-votes: each row is one global vote that
//! tools/x86_115.py ran through the three #115 handlers `0x28cd7a0`, `0x538cd30` and `0x5397b50`.

use action_wire::user::nested::global::{GlobalVote, UpperBb, VoteBbb};
use exchange::{global_actions::GlobalActionError, orchestrator::Exchange};

const ORACLE: &str = include_str!("../../../research/work-items/RE-011-i3917-bridge-switch-votes/oracle.tsv");

#[test]
fn bridge_votes_leave_the_state_of_115() {
    let (mut rows, mut accepted) = (0, 0);
    for line in ORACLE.lines().skip(1) {
        let cells: Vec<&str> = line.split('\t').collect();
        let [vote, value, switch, oaw, status, dvpd, switch_after, oaw_after, _] = cells[..] else { panic!("{line}") };
        let mut exchange = Exchange::new();
        exchange.end_state.latched = switch == "1";
        exchange.global_settings.oaw = oaw == "1";
        exchange.global_settings.dvpd = 7.5;
        let action = match vote {
            "ccc" => GlobalVote::ccc(VoteBbb { t: value }),
            "L" => GlobalVote::BB(UpperBb::UpperL(value == "1")),
            "o" => GlobalVote::BB(UpperBb::O(value == "1")),
            other => panic!("{other}"),
        };
        let got = match exchange.apply_global(0, &action, |_| panic!("unexpected name lookup")) {
            Ok(()) => 0x1a2,
            Err(GlobalActionError::Rejected { status, detail: None }) => status,
            Err(other) => panic!("{line}: {other:?}"),
        };
        assert_eq!(format!("{got:x}"), status, "{line}");
        let settings = &exchange.global_settings;
        assert_eq!(format!("{:016x}", settings.dvpd.to_bits()), dvpd, "{line}");
        assert_eq!(u8::from(exchange.end_state.latched).to_string(), switch_after, "{line}");
        assert_eq!(u8::from(settings.oaw).to_string(), oaw_after, "{line}");
        rows += 1;
        accepted += u32::from(got == 0x1a2);
    }
    assert_eq!((rows, accepted), (73, 50));
}
