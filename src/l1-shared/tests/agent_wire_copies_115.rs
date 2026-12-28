//! Replay the shared outputs of four #115 MainAgent and four ExtraAgent FDEs.
use l1_shared::agent_wire::{
    serialize_extra_agent_msgpack, serialize_extra_agent_msgpack_into,
    serialize_main_agent_msgpack, serialize_main_agent_msgpack_into, AgentTimestamp, ExtraAgent,
    MainAgent, MsgPackStructMode,
};

const DATA: &str =
    include_str!("../../../research/work-items/RE-001-i3914-agent-wire-copies-115/vectors.tsv");

fn bytes(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn owned_and_borrowed_agent_records_agree_with_node_115() {
    let mut counts = [0, 0];
    for (index, line) in DATA.lines().skip(1).enumerate() {
        let row: Vec<_> = line.split('\t').collect();
        let [kind, flag, address, date, seconds, frac, name, repeats, prefix, cap, before, after] =
            <[&str; 12]>::try_from(row).unwrap();
        let mode = match flag {
            "1" => MsgPackStructMode::Map,
            "0" => MsgPackStructMode::Array,
            _ => panic!("invalid struct-map flag"),
        };
        let address = bytes(address).try_into().unwrap();
        let valid_until = (date != "0").then(|| {
            AgentTimestamp::from_raw_packed(
                date.parse().unwrap(),
                seconds.parse().unwrap(),
                frac.parse().unwrap(),
            )
            .unwrap()
        });
        let name = String::from_utf8(bytes(name).repeat(repeats.parse().unwrap())).unwrap();
        let mut expected = bytes(before);
        expected.extend_from_slice(name.as_bytes());
        expected.extend(bytes(after));
        let prefix = bytes(prefix);
        let mut appended = Vec::with_capacity(cap.parse().unwrap());
        appended.extend_from_slice(&prefix);
        let fresh = match kind {
            "main_rmp" => {
                counts[0] += 1;
                assert!(name.is_empty());
                let agent = MainAgent {
                    valid_until,
                    address,
                };
                serialize_main_agent_msgpack_into(&agent, mode, &mut appended).unwrap();
                serialize_main_agent_msgpack(&agent, mode)
            }
            "extra_rmp" => {
                counts[1] += 1;
                let agent = ExtraAgent {
                    name,
                    valid_until,
                    address,
                };
                serialize_extra_agent_msgpack_into(&agent, mode, &mut appended).unwrap();
                serialize_extra_agent_msgpack(&agent, mode)
            }
            _ => panic!("unknown record type"),
        };
        assert!(expected.starts_with(&prefix));
        assert!(appended == expected, "append mismatch in vector {index}");
        assert!(
            fresh == expected[prefix.len()..],
            "fresh mismatch in vector {index}"
        );
    }
    assert_eq!(counts, [36, 180]);
}

fn tracker(case: &str) -> l1_shared::agent_tracker::AgentTracker {
    use l1_shared::agent_tracker::{AgentTracker, PendingRemoval};
    const INPUT: &str = include_str!(
        "../../../research/work-items/RE-001-i3914-agent-wire-copies-115/tracker-input.tsv"
    );
    fn address(start: &str) -> [u8; 20] {
        let first = start.parse::<u8>().unwrap();
        std::array::from_fn(|j| first + j as u8)
    }
    fn stamp(tag: &str) -> Option<AgentTimestamp> {
        match tag {
            "0" => None,
            "1" => {
                Some(AgentTimestamp::from_ymd_hms_nano(2024, 2, 29, 12, 34, 56, 123_000).unwrap())
            }
            "2" => Some(
                AgentTimestamp::from_ymd_hms_nano(2016, 12, 31, 23, 59, 59, 1_123_456_789).unwrap(),
            ),
            _ => panic!("unknown timestamp"),
        }
    }
    let mut t = AgentTracker::new();
    for line in INPUT.lines() {
        let (id, data) = line.split_once('\t').unwrap();
        if id != case {
            continue;
        }
        match data.split('\t').collect::<Vec<_>>().as_slice() {
            ["primary", owner, agent, tag] => t.user_to_main_agent.push((
                address(owner),
                MainAgent {
                    address: address(agent),
                    valid_until: stamp(tag),
                },
            )),
            ["named", owner] => t.user_to_extra_agents.push((address(owner), vec![])),
            ["extra", owner, agent, tag, name] => {
                let (key, agents) = t.user_to_extra_agents.last_mut().unwrap();
                assert_eq!(*key, address(owner));
                agents.push(ExtraAgent {
                    address: address(agent),
                    valid_until: stamp(tag),
                    name: String::from_utf8(bytes(name)).unwrap(),
                });
            }
            ["reverse", agent, owner] => t.agent_to_user.push((address(agent), address(owner))),
            ["nonces", owner, values @ ..] => {
                let mut queue = std::collections::VecDeque::with_capacity(values.len() + 2);
                for v in values.iter().rev() {
                    queue.push_front(v.parse().unwrap());
                }
                t.nonces.push((address(owner), queue));
            }
            ["pending", owner] => t.pending.push((address(owner), Default::default())),
            ["removal", owner, agent, tag] => {
                let (key, items) = t.pending.last_mut().unwrap();
                assert_eq!(*key, address(owner));
                assert!(items.insert(PendingRemoval {
                    agent: address(agent),
                    remove_at: stamp(tag).unwrap()
                }));
            }
            _ => panic!("unknown row {line}"),
        }
    }
    t
}

#[test]
fn five_map_snapshots_match_both_node_115_writers_in_each_mode() {
    use l1_shared::agent_wire::{
        serialize_agent_tracker_msgpack, serialize_agent_tracker_pretty_json,
    };
    const OUTPUT: &str = include_str!(
        "../../../research/work-items/RE-001-i3914-agent-wire-copies-115/tracker-output.tsv"
    );
    let mut rows = OUTPUT.lines();
    for case in ["0", "1", "2", "15", "16"] {
        let t = tracker(case);
        for mode in ["json", "array", "map"] {
            let mut row = rows.next().unwrap().split('\t');
            assert_eq!(row.next(), Some(case));
            assert_eq!(row.next(), Some(mode));
            let expected = bytes(row.next().unwrap());
            assert!(row.next().is_none());
            let actual = match mode {
                "json" => serialize_agent_tracker_pretty_json(&t).into_bytes(),
                "map" => serialize_agent_tracker_msgpack(&t, MsgPackStructMode::Map).unwrap(),
                _ => serialize_agent_tracker_msgpack(&t, MsgPackStructMode::Array).unwrap(),
            };
            assert!(
                actual == expected,
                "case {case} {mode}, lengths {} and {}, first differing offset {:?}",
                actual.len(),
                expected.len(),
                actual.iter().zip(&expected).position(|(a, b)| a != b)
            );
        }
    }
    assert!(rows.next().is_none());
}
