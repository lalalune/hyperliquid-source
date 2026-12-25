//! Read whole tables written by both licensed native builds. No block
//! handle, metadata field, dictionary or decompressed key is supplied.
use node115_db::block_reader::{
    OfflineBlockReader,
    block_contents::{ContentsError, LookupError, Point, TableBlockError},
};

const PLAIN_AND_RAW: &str =
    include_str!("../../../research/work-items/RE-009-i3910-dicttable44/fixtures.txt");
const SPECIAL: &str =
    include_str!("../../../research/work-items/RE-009-i3910-dicttable44/special.txt");
const NEGATIVE: &str =
    include_str!("../../../research/work-items/RE-009-i3910-dicttable44/negative.txt");
const FINALIZED: &str =
    include_str!("../../../research/work-items/RE-009-i3910-zdtrained44/fixtures.txt");
const TRAINED: &str =
    include_str!("../../../research/work-items/RE-009-i3910-zdtrained44/trained.txt");
const DAMAGED: &str =
    include_str!("../../../research/work-items/RE-009-i3910-zdtrained44/negative.txt");

const MAX: u64 = u64::MAX >> 8;
const LIMIT: usize = 1 << 20;

fn table(row: &str) -> (&str, usize, Vec<u8>) {
    let [kind, version, _, _, _, raw, _, _] = row.split_ascii_whitespace().collect::<Vec<_>>()[..]
    else {
        panic!("bad native row")
    };
    let bytes = (0..raw.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
        .collect();
    (kind, version.parse().unwrap(), bytes)
}

fn prefix(version: usize) -> Vec<u8> {
    (0..180 + 17 * version)
        .map(|j| (36 + (13 * j + 5 * version) % 79) as u8)
        .collect()
}

#[test]
fn raw_finalized_and_ingested_tables() {
    let mut count = 0;
    for row in PLAIN_AND_RAW
        .lines()
        .chain(FINALIZED.lines())
        .chain(SPECIAL.lines())
    {
        let (kind, version, file) = table(row);
        let reader = OfflineBlockReader::new(&file);
        let sequence = if kind == "global-seqno" { 42 } else { 0 };
        let value = prefix(version);
        for (key, bytes) in [
            (b"acct".as_slice(), value.as_slice()),
            (b"acct-z", &value[3..]),
        ] {
            let response = reader.lookup_table(key, sequence, None, LIMIT).unwrap();
            assert_eq!(
                response.visible(),
                Point::Value {
                    sequence,
                    value: bytes
                }
            );
            assert_eq!(response.covering_sequence, 0);
            if sequence > 0 {
                assert_eq!(
                    reader
                        .lookup_table(key, sequence - 1, None, LIMIT)
                        .unwrap()
                        .point,
                    Point::Missing
                );
                assert!(
                    reader
                        .lookup_table(key, MAX, Some(sequence + 1), LIMIT)
                        .is_err()
                );
            }
        }
        assert_eq!(
            reader
                .lookup_table(b"acct-a", MAX, None, LIMIT)
                .unwrap()
                .point,
            Point::Missing
        );
        count += 1;
    }
    assert_eq!(count, 48 + 12 + 7);
}

#[test]
fn trained_history_and_shortened_separators() {
    let mut hits = 0;
    for row in TRAINED.lines() {
        let (_, version, file) = table(row);
        let reader = OfflineBlockReader::new(&file);
        for i in 0..32 {
            let key = format!("acct-{}", 1000 + i);
            let mut value = prefix(version);
            value.extend(format!("a{} sample {i}", i % 3).bytes());
            let get = reader
                .lookup_table(key.as_bytes(), MAX, None, LIMIT)
                .unwrap();
            assert_eq!(get.point, Point::Value { sequence: 0, value });
            hits += 1;
        }
        for separator in ["acct-101", "acct-102", "acct-103"] {
            assert_eq!(
                reader
                    .lookup_table(separator.as_bytes(), MAX, None, LIMIT)
                    .unwrap()
                    .point,
                Point::Missing
            );
        }
    }
    assert_eq!(hits, 384);
}

#[test]
fn damaged_dictionary_with_valid_trailer() {
    let mut n = 0;
    for row in DAMAGED.lines() {
        let (kind, _, file) = table(row);
        let key = if kind.starts_with("train-") {
            b"acct-1000".as_slice()
        } else {
            b"acct"
        };
        let got = OfflineBlockReader::new(&file).lookup_table(key, MAX, None, LIMIT);
        assert_eq!(
            got,
            Err(LookupError::Table(TableBlockError::Contents(
                ContentsError::InvalidZstd
            ))),
            "{kind}"
        );
        n += 1;
    }
    assert_eq!(n, 16);
}

#[test]
fn block_damage_and_untrusted_limits() {
    let mut changed = 0;
    for row in NEGATIVE.lines() {
        let (kind, ver, file) = table(row);
        let reader = OfflineBlockReader::new(&file);
        let get = reader.lookup_table(b"acct", MAX, None, LIMIT);
        if kind == "dict-replaced" {
            // Both reference codecs decode the substituted raw history
            // successfully. The first shared length is now 33, impossible
            // at restart zero even though the trailer still matches.
            assert_eq!(get, Err(LookupError::InvalidData), "{ver}");
        } else {
            assert!(get.is_err(), "{kind}");
        }
        changed += 1;
    }
    assert_eq!(changed, 52);
    let (_, _, file) = table(PLAIN_AND_RAW.lines().next().unwrap());
    let reader = OfflineBlockReader::new(&file);
    for cut in 0..file.len() {
        assert!(
            OfflineBlockReader::new(&file[..cut])
                .lookup_table(b"acct", MAX, None, LIMIT)
                .is_err(),
            "cut {cut}"
        );
    }
    for bound in [0, 1, 40, 100] {
        assert!(reader.lookup_table(b"acct", MAX, None, bound).is_err());
    }
    assert_eq!(
        reader.lookup_table(b"acct", MAX + 1, None, LIMIT),
        Err(LookupError::InvalidSequence)
    );
    assert_eq!(
        reader.lookup_table(b"acct", 0, Some(MAX + 1), LIMIT),
        Err(LookupError::InvalidSequence)
    );
}
