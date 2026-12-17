use action_wire::rmp_signable::Broadcaster;
use bridge::{broadcaster, Kind, Serializer, Sink, Write};

fn main() {
    let log = include_str!("target.log");
    let outer = include_str!("../borrowed-first-errors/target.log");
    let mut cases = 0;
    for row in log.lines().filter(|r| r.starts_with("case ")) {
        let fields: Vec<_> = row.split_whitespace().collect();
        let flags: u8 = fields[1].parse().unwrap();
        let fail: u8 = fields[2].parse().unwrap();
        let key_result = Write(
            match fail {
                0 => Kind::Marker,
                1 => Kind::Data,
                _ => Kind::Ok,
            },
            0xbad11,
        );
        let child_result = if fail == 3 {
            [1 << 63, 1, 0xbad07]
        } else {
            [(1 << 63) + 4, 0, 0]
        };
        let mut sink = Sink {
            bytes: b"XYZ".to_vec(),
            key_result,
            child_result,
        };
        let mut ser = Serializer {
            sink: &mut sink,
            reserved: [0; 2],
            human: flags & 2 != 0,
            named: flags & 1 != 0,
        };
        let data = if flags & 16 != 0 {
            Broadcaster::Broadcaster(std::array::from_fn(|i| 41 + i as u8))
        } else {
            Broadcaster::Evm(std::array::from_fn(|i| 41 + i as u8))
        };
        let mut status = [42; 3];
        broadcaster(&mut status, &mut ser, &data);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex(&sink.bytes), fields[3]);
        let words = if fail == 2 { 1 } else { 3 };
        assert_eq!(
            hex(&status[..words]
                .iter()
                .flat_map(|w| w.to_le_bytes())
                .collect::<Vec<_>>()),
            fields[4]
        );
        if fail == 2 {
            let wire = outer
                .lines()
                .find_map(|s| s.strip_prefix(&format!("wire {flags} ")))
                .unwrap();
            assert!(wire.ends_with(&fields[3][6..]));
        }
        cases += 1;
    }
    assert_eq!(cases, 24);
    println!("8 complete suffixes, 8 key failures and 8 variant failures passed");
}
