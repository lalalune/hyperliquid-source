use action_wire::{
    rmp_signable::DelayedActionRecord,
    user::{BorrowedWrite, BroadcasterWrite, ContainerMode, DataMode, DelayedWrite},
};

#[test]
fn nested_first_error_reaches_delayed_caller() {
    let log = include_str!("../../../research/work-items/RE-005-node115-delayed-action-wire/broadcaster-nested-errors/target.log");
    let mut counts = (0, 0);
    for record in log.split("\nwire ").skip(1) {
        let mut lines = record.lines();
        let header: Vec<_> = lines.next().unwrap().split_whitespace().collect();
        let flags: u8 = header[0].parse().unwrap();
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
        let wire: Vec<u8> = (0..header[1].len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&header[1][i..i + 2], 16).unwrap())
            .collect();
        let delayed = DelayedActionRecord::decode(&wire[3..], data).unwrap();
        let failures: Vec<_> = lines
            .map(|l| l.split_whitespace().collect::<Vec<_>>())
            .collect();
        counts.0 += 1;
        counts.1 += failures.len();
        for stop in 0..=failures.len() {
            let mut out = b"XYZ".to_vec();
            let mut calls = 0;
            let result = delayed.try_append_borrowed(&mut out, mode, |buf, call| {
                if let BorrowedWrite::Field(DelayedWrite::Broadcaster(value)) = call {
                    return value.try_append_field(buf, mode, |buf, op| {
                        use BroadcasterWrite::*;
                        let row = &failures[2 * calls];
                        assert_eq!(buf.len(), row[3].parse::<usize>().unwrap());
                        let site = match op {
                            Name("broadcaster") => "0x282f593",
                            MapOne if flags & 16 == 0 => "0x22ec5b3",
                            MapOne => "0x22ec563",
                            Name("Evm") => "0x22ec5d1",
                            Name("Broadcaster") => "0x22ec581",
                            Evm(_) => "0x22ec5e5",
                            Address(_) => "0x22ec5a1",
                            _ => panic!(),
                        };
                        assert_eq!(site, row[1]);
                        calls += 1;
                        if stop > 0 && (stop - 1) / 2 == calls - 1 {
                            return Err([1u64 << 63, ((stop - 1) % 2) as u64, 0xbad11]);
                        }
                        op.append(buf, data);
                        Ok(())
                    });
                }
                call.append(buf, mode, data);
                Ok(())
            });
            if stop == 0 {
                assert_eq!(result, Some(Ok(())));
                assert_eq!(calls * 2, failures.len());
                assert_eq!(out, wire);
            } else {
                let row = &failures[stop - 1];
                let status = result.unwrap().unwrap_err();
                assert_eq!(calls, stop.div_ceil(2));
                assert_eq!(out, wire[..row[3].parse().unwrap()]);
                assert_eq!(
                    status
                        .iter()
                        .flat_map(|word| word.to_le_bytes())
                        .map(|x| format!("{x:02x}"))
                        .collect::<String>(),
                    row[4]
                );
            }
        }
    }
    assert_eq!(counts, (32, 224));
}
