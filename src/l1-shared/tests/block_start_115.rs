//! Replay each of the common state snapshots and the extra tip store.
use l1_shared::{
    agent_wire::AgentTimestamp,
    block_start::{BeginWork, BlockGuard, BlockStart, BlockStartError},
};

const CLOCKS: &str =
    include_str!("../../../research/work-items/RE-010-i3914-block-start-tip-5483f50/clocks.tsv");
const STARTS: &str =
    include_str!("../../../research/work-items/RE-010-i3914-block-start-tip-5483f50/starts.tsv");

#[test]
fn begin_and_step_block_match_the_three_node_115_entries() {
    let times: Vec<_> = CLOCKS
        .lines()
        .map(|line| {
            let mut words = line.split('\t').map(|s| s.parse().unwrap());
            let t = AgentTimestamp::from_raw_packed(
                words.next().unwrap(),
                words.next().unwrap(),
                words.next().unwrap(),
            )
            .unwrap();
            assert_eq!(words.next(), None);
            t
        })
        .collect();
    let time = |s: &str| times[s.parse::<usize>().unwrap()];
    assert_eq!(STARTS.lines().count(), 363);
    for (index, row) in STARTS.lines().skip(1).enumerate() {
        let [incoming, stored, height, round, stop, switch, chain, period, last, flag, result, new_height, current, previous, bucket, tip_height, tip_time] =
            <[&str; 17]>::try_from(row.split('\t').collect::<Vec<_>>()).unwrap();
        let guard = BlockGuard {
            period_ms: period.parse().unwrap(),
            chain: chain.parse().unwrap(),
            stop_height: stop.parse().unwrap(),
            stop_switch: switch.parse().unwrap(),
        };
        let incoming = time(incoming);
        let before = time(stored);
        let round = round.parse().unwrap();
        let flag = flag == "1";
        let expected = match result {
            "work" => Ok(Some(BeginWork {
                incoming,
                before,
                flag,
            })),
            "skip" => Ok(None),
            "panic" => Err(BlockStartError::SimulatedPanic),
            "division" => Err(BlockStartError::ZeroPeriod),
            _ => panic!("unknown exit"),
        };
        for tipped in [false, true] {
            let mut state = BlockStart {
                current: before,
                previous: times[0],
                height: height.parse().unwrap(),
                round: 1,
                phase: Some(77),
                last_bucket: last.parse().unwrap(),
                tip: tipped.then_some((99, times[1])),
            };
            assert_eq!(
                state.advance(guard, incoming, round, flag),
                expected,
                "case {index}"
            );
            assert_eq!(
                state,
                BlockStart {
                    current: time(current),
                    previous: time(previous),
                    height: new_height.parse().unwrap(),
                    round,
                    phase: (result == "skip").then_some(0),
                    last_bucket: bucket.parse().unwrap(),
                    tip: tipped.then_some((tip_height.parse().unwrap(), time(tip_time))),
                },
                "case {index}"
            );
        }
    }
}
