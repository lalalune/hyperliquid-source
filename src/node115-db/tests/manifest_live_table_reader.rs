use node115_db::rocks_db::manifest_tables::{ManifestError, Table, live_tables};
use std::fs;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn checkpoint_manifest_agrees_with_live_files_metadata() {
    let capture = match std::env::var_os("HL_MANIFEST_FIXTURE") {
        Some(path) => fs::read_to_string(path).unwrap(),
        None => include_str!(
            "../../../research/work-items/RE-009-manifest-live-table-reader-115/capture.txt"
        )
        .to_owned(),
    };
    let mut records = Vec::new();
    let mut expected = Vec::new();
    for line in capture.lines() {
        if let Some(raw) = line.strip_prefix("edit ") {
            records.push(if raw == "-" { Vec::new() } else { unhex(raw) });
        } else {
            let fields: Vec<u64> = line
                .strip_prefix("table ")
                .unwrap()
                .split_whitespace()
                .map(|n| n.parse().unwrap())
                .collect();
            expected.push(Table {
                family: fields[0] as u32,
                level: fields[1] as u32,
                file: fields[2],
                bytes: fields[3],
            });
        }
    }
    expected.sort();
    assert!(expected.iter().any(|t| t.family == 1) && expected.iter().any(|t| t.family == 0));
    let full = live_tables(records.iter().map(Vec::as_slice)).unwrap();
    assert_eq!(full.tables, expected);
    assert_eq!(full.buffered_edits, 0);
    let mut previous = Vec::new();
    let mut incomplete = 0;
    for end in 1..=records.len() {
        let inventory = live_tables(records[..end].iter().map(Vec::as_slice)).unwrap();
        if inventory.buffered_edits > 0 {
            incomplete += 1;
            assert_eq!(inventory.tables, previous);
        }
        previous = inventory.tables;
    }
    assert!(incomplete > 0);
    // A CF-drop edit can appear after all SST additions.
    records.push(vec![200, 1, 1, 202, 1]);
    let dropped = live_tables(records.iter().map(Vec::as_slice)).unwrap();
    assert_eq!(
        dropped.tables,
        expected
            .into_iter()
            .filter(|t| t.family == 0)
            .collect::<Vec<_>>()
    );
}

#[test]
fn rejects_broken_countdowns_and_unsupported_required_fields() {
    let first: &[u8] = &[0xac, 2, 1];
    assert_eq!(
        live_tables([first, first]),
        Err(ManifestError::InvalidGroup)
    );
    assert_eq!(live_tables([first, &[]]), Err(ManifestError::InvalidGroup));
    assert_eq!(live_tables([&[0x67][..]]), Err(ManifestError::BadEncoding));
    assert_eq!(
        live_tables([&[8][..]]),
        Err(ManifestError::UnsupportedTag(8))
    );
}

fn table_addition(level: u8) -> Vec<u8> {
    let mut record = vec![103, level, 7, 64];
    for _ in 0..2 {
        record.extend_from_slice(&[8, 0, 0, 0, 0, 0, 0, 0, 0]);
    }
    record.extend_from_slice(&[0, 0, 1]);
    record
}

#[test]
fn rejects_conflicting_live_table_edits_and_preserves_trivial_moves() {
    let added = table_addition(0);
    let other_level = table_addition(1);

    for duplicate in [&added, &other_level] {
        assert_eq!(
            live_tables([added.as_slice(), duplicate.as_slice()]),
            Err(ManifestError::DuplicateLiveTable { family: 0, file: 7 })
        );
    }
    for removal in [[6, 0, 8], [6, 1, 7]] {
        assert_eq!(
            live_tables([added.as_slice(), &removal]),
            Err(ManifestError::InvalidTableRemoval {
                family: 0,
                level: u32::from(removal[1]),
                file: u64::from(removal[2])
            })
        );
    }

    let mut moved = vec![6, 0, 7];
    moved.extend_from_slice(&other_level);
    assert_eq!(
        live_tables([added.as_slice(), moved.as_slice()])
            .unwrap()
            .tables,
        [Table {
            family: 0,
            level: 1,
            file: 7,
            bytes: 64
        }]
    );
}
