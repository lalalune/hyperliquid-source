use action_wire::{
    rmp_signable::DelayedActionRecord,
    user::{BorrowedWrite, ContainerMode, DataMode, DelayedWrite},
};

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn borrowed_calls_and_prefixes() {
    let log = include_str!("../../../research/work-items/RE-005-node115-delayed-action-wire/borrowed-first-errors/target.log");
    let mut count = (0, 0);
    for record in log.split("\nwire ").skip(1) {
        let mut lines = record.lines();
        let (flags, hex) = lines.next().unwrap().split_once(' ').unwrap();
        let flags: u8 = flags.parse().unwrap();
        let mode = if flags & 1 == 1 {
            ContainerMode::Map
        } else {
            ContainerMode::Array
        };
        let data = if flags & 2 == 2 {
            DataMode::Hex
        } else {
            DataMode::Binary
        };
        let wire = bytes(hex);
        let delayed = DelayedActionRecord::decode(&wire[3..], data).unwrap();
        let stops: Vec<_> = lines
            .take_while(|l| l.starts_with("stop "))
            .map(|l| l.split_whitespace().collect::<Vec<_>>())
            .collect();
        count.0 += 1;
        count.1 += stops.len();
        for stop in 0..=stops.len() {
            let mut out = b"XYZ".to_vec();
            let mut calls = 0;
            let result = delayed.try_append_borrowed(&mut out, mode, |buf, v| {
                use BorrowedWrite::*;
                use DelayedWrite::*;
                let row = &stops[calls];
                calls += 1;
                assert_eq!(buf.len(), row[3].parse::<usize>().unwrap());
                let target = match v {
                    Header(n) => {
                        assert_eq!(format!("u{n}"), row[4]);
                        if mode == ContainerMode::Map {
                            "0x25e7670"
                        } else {
                            "0x25e7940"
                        }
                    }
                    Field(Key(k)) => {
                        assert_eq!(k.as_bytes(), bytes(&row[4][1..]));
                        "0x25e8750"
                    }
                    Field(User(_)) => "0x2277b70",
                    Field(Action(_)) => "0x2bce570",
                    Field(Unsigned(n)) => {
                        assert_eq!(format!("u{n}"), row[4]);
                        "0x25e9c70"
                    }
                    Field(Frontend(_)) => "0x226a240",
                    Field(Nil) => "0x226a420",
                    Field(Broadcaster(_)) => "0x282f570",
                };
                assert_eq!(target, row[2]);
                if calls == stop {
                    return Err(bytes(row[5]));
                }
                v.append(buf, mode, data);
                Ok(())
            });
            if stop == 0 {
                assert_eq!(
                    (calls, result, out),
                    (stops.len(), Some(Ok(())), wire.clone())
                );
            } else {
                let row = &stops[stop - 1];
                assert_eq!(calls, stop);
                assert_eq!(result, Some(Err(bytes(row[5]))));
                assert_eq!(out, wire[..row[3].parse().unwrap()]);
            }
        }
        let invalid = DelayedActionRecord {
            action: &delayed.action[1..],
            ..delayed
        };
        let mut out = vec![42];
        assert_eq!(
            invalid.try_append_borrowed(&mut out, mode, |_, _| -> Result<(), ()> { panic!() }),
            None
        );
        assert_eq!(out, [42]);
    }
    assert_eq!(count, (32, 400));
}
