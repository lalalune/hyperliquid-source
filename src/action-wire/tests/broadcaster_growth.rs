use action_wire::{
    rmp_signable::DelayedActionRecord,
    user::{BorrowedWrite, ContainerMode, DataMode, DelayedWrite, WriteFailure},
};

fn bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn borrowed_growth_failure_keeps_only_completed_chunks() {
    let log = include_str!("../../../research/work-items/RE-005-node115-delayed-action-wire/broadcaster-growth-errors/target.log");
    let mut count = 0;
    for record in log.split("\nwire ").skip(1) {
        let mut rows = record.lines();
        let header: Vec<_> = rows.next().unwrap().split_whitespace().collect();
        let flags: u8 = header[0].parse().unwrap();
        let base: usize = header[1].parse().unwrap();
        let wire = bytes(header[2]);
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
        let delayed = DelayedActionRecord::decode(&wire[3..], data).unwrap();
        for spare in 0..=wire.len() - base {
            let mut out = b"XYZ".to_vec();
            let mut rejected = false;
            let result = delayed
                .try_append_borrowed(&mut out, mode, |buf, call| {
                    if let BorrowedWrite::Field(DelayedWrite::Broadcaster(value)) = call {
                        assert_eq!(buf.len(), base);
                        return value.try_append_field(buf, mode, |buf, op| {
                            op.try_write(data, |chunk| {
                                assert!(!rejected);
                                if buf.len() + chunk.len() > base + spare {
                                    rejected = true;
                                    return Err(0x2600000003u64);
                                }
                                buf.extend_from_slice(chunk);
                                Ok(())
                            })
                        });
                    }
                    call.append(buf, mode, data);
                    Ok(())
                })
                .unwrap();
            if spare == wire.len() - base {
                assert_eq!(result, Ok(()));
                assert_eq!(out, wire);
                assert!(rows.next().is_none());
                continue;
            }
            let row: Vec<_> = rows.next().unwrap().split_whitespace().collect();
            assert_eq!(spare, row[1].parse::<usize>().unwrap());
            assert_eq!(out, wire[..row[3].parse().unwrap()]);
            let status = match result.unwrap_err() {
                WriteFailure::Marker(e) => [1u64 << 63, 0, e],
                WriteFailure::Data(e) => [1u64 << 63, 1, e],
                WriteFailure::LengthOverflow => panic!(),
            };
            assert_eq!(
                status
                    .into_iter()
                    .flat_map(u64::to_le_bytes)
                    .collect::<Vec<_>>(),
                bytes(row[4])
            );
            count += 1;
        }
    }
    assert_eq!(count, 374);
}
