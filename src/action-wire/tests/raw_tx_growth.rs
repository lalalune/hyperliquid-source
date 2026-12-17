use action_wire::user::{ContainerMode, DataMode, EvmRawTx, WriteFailure};

fn bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn raw_tx_preserves_prefix_across_length_transitions() {
    let log = include_str!("../../../research/work-items/RE-005-node115-delayed-action-wire/raw-tx-growth-errors/target.log");
    let mut counts = (0, 0);
    for record in log.split("\nwire ").skip(1) {
        let mut rows = record.lines();
        let header: Vec<_> = rows.next().unwrap().split_whitespace().collect();
        let flags: u8 = header[0].parse().unwrap();
        let n: usize = header[1].parse().unwrap();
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
        let input: Vec<_> = (0..n).map(|j| (13 * j + 7) as u8).collect();
        let tx = EvmRawTx { data: &input };
        let mut wire = bytes(header[2]);
        if data == DataMode::Binary {
            wire.extend_from_slice(&input);
        } else {
            wire.extend_from_slice(b"0x");
            for x in &input {
                wire.extend_from_slice(format!("{x:02x}").as_bytes());
            }
        }
        assert_eq!(tx.encode(mode, data).unwrap(), wire);
        counts.0 += 1;
        for row in rows {
            let r: Vec<_> = row.split_whitespace().collect();
            let spare: usize = r[1].parse().unwrap();
            let mut out = b"XYZ".to_vec();
            let mut failed = false;
            let err = tx
                .try_write(mode, data, |chunk| {
                    assert!(!failed && !chunk.is_empty());
                    if out.len() + chunk.len() > spare + 3 {
                        failed = true;
                        return Err(0x2600000003u64);
                    }
                    out.extend_from_slice(chunk);
                    Ok(())
                })
                .unwrap_err();
            assert_eq!(&out[..3], b"XYZ");
            assert_eq!(out[3..], wire[..r[3].parse().unwrap()]);
            let words = match err {
                WriteFailure::Marker(e) => [1u64 << 63, 0, e],
                WriteFailure::Data(e) => [1u64 << 63, 1, e],
                WriteFailure::LengthOverflow => panic!(),
            };
            assert_eq!(
                words
                    .into_iter()
                    .flat_map(u64::to_le_bytes)
                    .collect::<Vec<_>>(),
                bytes(r[4])
            );
            counts.1 += 1;
        }
    }
    assert_eq!(counts, (26, 504));
}
