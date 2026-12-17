use action_wire::{
    rmp_signable::DelayedActionRecord,
    user::{ContainerMode, DataMode, DelayedWrite},
};

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn inline_delayed_first_error() {
    let log = include_str!("../../../research/work-items/RE-005-node115-delayed-action-wire/inline-writer-errors/target.log");
    let mut rows = log
        .lines()
        .map(|s| s.split_whitespace().collect::<Vec<_>>())
        .peekable();
    let mut count = (0, 0);
    while let Some(line) = rows.next() {
        if line[0] != "wire" {
            continue;
        }
        let flags: u8 = line[1].parse().unwrap();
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
        let wire = bytes(line[2]);
        let record = DelayedActionRecord::decode(&wire[3..], data).unwrap();
        let mut stops = Vec::new();
        while rows.peek().is_some_and(|r| r[0] == "stop") {
            stops.push(rows.next().unwrap());
        }
        count.0 += 1;
        count.1 += stops.len();
        for stop in 0..=stops.len() {
            let mut out = b"XYZ".to_vec();
            let mut calls = 0;
            let result = record.try_append(&mut out, mode, |buf, v| {
                let row = &stops[calls];
                calls += 1;
                assert_eq!(buf.len(), row[3].parse::<usize>().unwrap());
                let target = match v {
                    DelayedWrite::User(_) => "0x226e3e0",
                    DelayedWrite::Action(_) => "0x2bcbbf0",
                    DelayedWrite::Key(s) => {
                        assert_eq!(s.as_bytes(), bytes(&row[4][1..]));
                        "0x25e8bf0"
                    }
                    DelayedWrite::Unsigned(n) => {
                        assert_eq!(n, row[4][1..].parse::<u64>().unwrap());
                        "0x25e9f10"
                    }
                    DelayedWrite::Frontend(_) => "0x226a340",
                    DelayedWrite::Nil => "0x226a3b0",
                    DelayedWrite::Broadcaster(_) => "0x282de90",
                };
                assert_eq!(target, row[2]);
                if calls == stop {
                    return Err(bytes(row[5]));
                }
                v.append(buf, mode, data);
                Ok(())
            });
            if stop == 0 {
                assert_eq!(calls, stops.len());
                assert_eq!(result, Some(Ok(())));
                assert_eq!(out, wire);
            } else {
                let row = &stops[stop - 1];
                assert_eq!(calls, stop);
                assert_eq!(result, Some(Err(bytes(row[5]))));
                assert_eq!(out, wire[..row[3].parse().unwrap()]);
            }
        }
        let mut prefix = vec![42];
        let malformed = DelayedActionRecord {
            action: &record.action[..record.action.len() - 1],
            ..record
        };
        assert_eq!(
            malformed.try_append(&mut prefix, mode, |_, _| Ok::<_, ()>(())),
            None
        );
        assert_eq!(prefix, [42]);
    }
    assert_eq!(count, (32, 288));
}
