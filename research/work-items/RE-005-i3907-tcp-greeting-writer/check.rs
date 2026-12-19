//! Exercise the same independently compiled writer object as the comparison.
use bincode_fork::{decode_from_slice, encode_to_vec, standard};
use net_utils::gossip::{BroadcastGroup, TcpGreeting, TcpId};
use tcp_greeting::Writer;

fn main() {
    // The two allocator modes have the same successful byte and capacity
    // observations. Select one row per input. Never induce a real OOM.
    let rows = include_str!("../RE-001-i11360-w14n7-greeting-growth/vectors.txt");
    let mut cases = 0;
    let mut by_spare = [0; 5];
    for line in rows.lines() {
        let mut fields = line.split('|');
        let input: Vec<usize> = fields
            .next()
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        let [flag, group, len, room, fail, moving] = input.try_into().unwrap();
        if fail != 0 || moving != 0 {
            continue;
        }
        assert_eq!(fields.next(), Some("1"));
        let capacity = fields.next().unwrap().parse::<usize>().unwrap();
        let length = fields.next().unwrap().parse::<usize>().unwrap();
        let hex = fields.next().unwrap();
        let expected: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let value = TcpGreeting {
            send_abci: [false, true][flag],
            broadcast_group: [BroadcastGroup::Default, BroadcastGroup::SplitClientBlocks][group],
            id: TcpId::Live,
        };
        let config = [0x1234, usize::MAX];
        let mut writer = Writer {
            config,
            bytes: Vec::with_capacity(len + room),
        };
        writer.bytes.extend_from_slice(&expected[..len]);
        assert_eq!(writer.bytes.capacity(), len + room);
        writer.append(&value).unwrap();
        assert_eq!(writer.config, config);
        assert_eq!(writer.bytes, expected);
        assert_eq!(
            (writer.bytes.len(), writer.bytes.capacity()),
            (length, capacity)
        );
        let suffix = &writer.bytes[len..];
        assert_eq!(encode_to_vec(value, standard()).unwrap(), suffix);
        assert_eq!(
            decode_from_slice::<TcpGreeting>(suffix, standard()).unwrap(),
            (value, 3)
        );
        by_spare[room] += 1;
        cases += 1;
    }
    assert_eq!(by_spare, [24; 5]);
    println!("{cases} appends and codec checks passed, spare 0..4: {by_spare:?}");
}
