use node115_outcome_record_msgpack::{
    CopyFamily, DirectSetError, EncodeError, OutcomeRecord, RecordLayout, encode_direct_set,
};

fn examples() -> [OutcomeRecord<'static>; 2] {
    [
        OutcomeRecord {
            outcome: 128,
            settle_fraction: "0.1",
            details: "前1",
            name: "n1",
            description: "d1",
            side_one: "yes1",
            side_two: "no1",
        },
        OutcomeRecord {
            outcome: 65536,
            settle_fraction: "0.2",
            details: "前2",
            name: "n2",
            description: "d2",
            side_one: "yes2",
            side_two: "no2",
        },
    ]
}

fn expectations() -> Vec<Vec<u8>> {
    include_str!("../../../research/work-items/RE-015-node115-direct-outcome-set/oracle.hex")
        .lines()
        .map(|line| {
            (0..line.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
                .collect()
        })
        .collect()
}

#[test]
fn matches_complete_nested_sets_in_both_layouts_and_all_copies() {
    let rows = examples();
    for family in [
        CopyFamily::Family226,
        CopyFamily::Family419,
        CopyFamily::Family52f,
    ] {
        for side in [0, 1, 2] {
            for (layout, expected) in [RecordLayout::Compact, RecordLayout::Named]
                .into_iter()
                .zip(expectations())
            {
                assert_eq!(
                    encode_direct_set(&rows, family, layout, side).unwrap(),
                    expected
                );
                assert_ne!(
                    encode_direct_set(&[rows[1], rows[0]], family, layout, side).unwrap(),
                    expected
                );
            }
        }
    }
}

#[test]
fn switches_outer_header_width_without_dropping_a_row() {
    let sample = examples()[0];
    let encode = |rows: &[OutcomeRecord<'_>]| {
        encode_direct_set(rows, CopyFamily::Family226, RecordLayout::Compact, 0).unwrap()
    };
    let single = encode(&[sample]);
    let record = &single[1..];
    for (n, header) in [0, 1, 15, 16, 65535, 65536]
        .into_iter()
        .zip(expectations().into_iter().skip(2))
    {
        let bytes = encode(&vec![sample; n]);
        assert_eq!(&bytes[..header.len()], header);
        let rows = &bytes[header.len()..];
        assert_eq!(rows.len(), n * record.len());
        assert!(rows.chunks_exact(record.len()).all(|row| row == record));
    }
}

#[test]
fn reports_the_existing_string_limit_even_in_a_later_row() {
    let mut rows = examples();
    let long = "x".repeat(65536);
    rows[1].side_two = &long;
    assert_eq!(
        encode_direct_set(&rows, CopyFamily::Family419, RecordLayout::Named, 2),
        Err(DirectSetError::Record(EncodeError::StringAtLeast65536Bytes))
    );
}
