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
