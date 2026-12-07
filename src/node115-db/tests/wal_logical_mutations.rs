use node115_db::rocks_db::wal_batch::{BatchError, Mutation, Record, WriteBatch};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-009-wal-logical-mutations-115/expected.txt");

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn reads_both_source_writer_batches_in_callback_order() {
    let mut lines = ORACLE.lines();
    for family in [0, 300] {
        let bytes = unhex(lines.next().unwrap().strip_prefix("bytes=").unwrap());
        let batch = WriteBatch::decode(&bytes).unwrap();
        let value = [b'X'; 129];
        let mutation = |sequence, operation| Record::Mutation {
            sequence,
            family,
            operation,
        };
        assert_eq!((batch.first_sequence, batch.mutation_count), (259, 5));
        assert_eq!(
            batch.records,
            [
                Record::LogData(b"start"),
                mutation(
                    259,
                    Mutation::Put {
                        key: b"k\0",
                        value: &value
                    }
                ),
                mutation(260, Mutation::Delete(b"gone")),
                mutation(261, Mutation::SingleDelete(b"once")),
                Record::LogData(b""),
                mutation(
                    262,
                    Mutation::Merge {
                        key: b"sum",
                        operand: b"+2"
                    }
                ),
                mutation(
                    263,
                    Mutation::DeleteRange {
                        start: b"a",
                        end: b"z"
                    }
                ),
            ]
        );
        let observed: Vec<_> = (&mut lines).take(7).collect();
        assert_eq!(
            observed,
            [
                "log:7374617274".to_owned(),
                format!("put:{family}:6B00:{}", "58".repeat(129)),
                format!("delete:{family}:676F6E65"),
                format!("single:{family}:6F6E6365"),
                "log:".to_owned(),
                format!("merge:{family}:73756D:2B32"),
                format!("range:{family}:61:7A"),
            ]
        );
    }
    assert_eq!(lines.next(), None);
}

#[test]
fn checks_the_complete_payload_count_and_sequence_range() {
    use BatchError::*;
    let empty = [0u8; 12];
    assert!(WriteBatch::decode(&empty).unwrap().records.is_empty());
    assert_eq!(WriteBatch::decode(&empty[..11]), Err(Truncated));
    let mut bytes = unhex(
        ORACLE
            .lines()
            .next()
            .unwrap()
            .strip_prefix("bytes=")
            .unwrap(),
    );
    bytes.pop();
    assert_eq!(WriteBatch::decode(&bytes), Err(Truncated));
    let mut bytes = vec![0; 12];
    bytes[8] = 1;
    assert_eq!(WriteBatch::decode(&bytes), Err(CountMismatch));
    bytes.extend([0, 0, 0, 0]);
    assert_eq!(WriteBatch::decode(&bytes), Err(CountMismatch));
    bytes[8] = 2;
    bytes[..8].fill(0xff);
    assert_eq!(WriteBatch::decode(&bytes), Err(SequenceOverflow));
    let mut bytes = vec![0; 12];
    bytes.push(9);
    assert_eq!(WriteBatch::decode(&bytes), Err(UnsupportedTag(9)));
    bytes[12] = 3;
    bytes.extend([0xff, 0xff, 0xff, 0xff, 0x10]);
    assert_eq!(WriteBatch::decode(&bytes), Err(InvalidVarint));
}

#[test]
fn checks_the_internal_key_sequence_ceiling_without_charging_log_data() {
    let max = (1_u64 << 56) - 1;
    let batch = |first: u64, count: u32, payload: &[u8]| {
        let mut bytes = first.to_le_bytes().to_vec();
        bytes.extend_from_slice(&count.to_le_bytes());
        bytes.extend_from_slice(payload);
        bytes
    };
    let one = [0, 1, b'k'];
    let two = [0, 1, b'k', 3, 0, 0, 1, b'l'];
    let bytes = batch(max - 1, 2, &two);
    let decoded = WriteBatch::decode(&bytes).unwrap();
    assert!(matches!(
        decoded.records.as_slice(),
        [Record::Mutation { sequence: first, .. }, Record::LogData(b""), Record::Mutation { sequence: last, .. }]
            if (*first, *last) == (max - 1, max)
    ));
    assert!(WriteBatch::decode(&batch(max, 1, &one)).is_ok());
    assert_eq!(
        WriteBatch::decode(&batch(max + 1, 1, &one)),
        Err(BatchError::SequenceOverflow)
    );
    assert_eq!(
        WriteBatch::decode(&batch(max, 2, &two)),
        Err(BatchError::SequenceOverflow)
    );
    assert_eq!(
        WriteBatch::decode(&batch(max + 1, 0, &[3, 0]))
            .unwrap()
            .records,
        [Record::LogData(b"")]
    );
}
