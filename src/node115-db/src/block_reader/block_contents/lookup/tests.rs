use super::*;
use std::collections::BTreeMap;

const INDEX: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../research/work-items/RE-009-i3910-sstindex44/fixtures.txt"
));
const INDEX_GET: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../research/work-items/RE-009-i3910-sstindex44/lookups.txt"
));
const TABLES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../research/work-items/RE-009-i3910-sstvisibility44/fixtures.txt"
));
const GET: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../research/work-items/RE-009-i3910-sstvisibility44/lookups.txt"
));
const TIES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../research/work-items/RE-009-i3910-sstvisibility44/ties/fixtures.txt"
));
const TIES_GET: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../research/work-items/RE-009-i3910-sstvisibility44/ties/lookups.txt"
));

const HASH: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../research/work-items/RE-009-i3910-ssthash45/fixtures.txt"
));
const HASH_GET: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../research/work-items/RE-009-i3910-ssthash45/lookups.txt"
));

const LATEST: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../research/work-items/RE-009-i3910-sstvisibility44/limits/lookups.txt"
));

const PARTITIONS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../research/work-items/RE-009-i3910-sstpartition45/fixtures.txt"
));
const PARTITION_GET: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../research/work-items/RE-009-i3910-sstpartition45/lookups.txt"
));

fn bytes(s: &str) -> Vec<u8> {
    if s == "-" {
        return vec![];
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn offsets(s: &str) -> Vec<u64> {
    if s == "-" {
        vec![]
    } else {
        s.split(',').map(|s| s.parse().unwrap()).collect()
    }
}

fn files(s: &str, pos: usize) -> BTreeMap<&str, Vec<u8>> {
    s.lines()
        .map(|line| {
            let row: Vec<_> = line.split_ascii_whitespace().collect();
            (row[1], bytes(row[pos]))
        })
        .collect()
}

#[test]
fn native_binary_index_reads_and_first_key_gaps() {
    let tables = files(INDEX, 10);
    let mut hits = 0;
    let mut multiple = 0;
    let mut skipped = 0;
    for line in INDEX_GET.lines() {
        let q: Vec<_> = line.split_ascii_whitespace().collect();
        let reader = OfflineBlockReader::new(&tables[q[1]]);
        let mut seen = Vec::new();
        let result = reader
            .lookup(
                &bytes(q[2]),
                ReadAt::at(q[3].parse().unwrap()),
                None,
                1 << 20,
                |h| seen.push(h),
            )
            .unwrap_or_else(|e| panic!("{line} {e:?}"));
        let handle = q[4].parse().ok().map(|offset| BlockHandle {
            offset,
            size: q[5].parse().unwrap(),
        });
        assert_eq!(seen.first().copied(), handle, "{line}");
        assert_eq!(
            seen.iter().map(|h| h.offset).collect::<Vec<_>>(),
            offsets(q[7]),
            "{line}"
        );
        multiple += usize::from(seen.len() > 1);
        skipped += usize::from(seen.is_empty());
        assert_eq!(result.covering_sequence, 0);
        if q[6] == "-" {
            assert_eq!(result.point, Point::Missing, "{line}");
        } else {
            assert_eq!(
                result.point,
                Point::Value {
                    sequence: 0,
                    value: bytes(q[6])
                },
                "{line}"
            );
            hits += 1;
        }
    }
    assert_eq!(
        (
            tables.len(),
            INDEX_GET.lines().count(),
            hits,
            multiple,
            skipped
        ),
        (10, 415, 105, 96, 40)
    );
}

#[test]
fn native_sequence_range_deletion_and_type_ties() {
    let mut count = 0;
    for (files_text, gets, latest) in [
        (TABLES, GET, false),
        (TIES, TIES_GET, false),
        (HASH, HASH_GET, false),
        (PARTITIONS, PARTITION_GET, false),
        (TABLES, LATEST, true),
    ] {
        let tables = files(files_text, 7);
        for line in gets.lines() {
            let q: Vec<_> = line.split_ascii_whitespace().collect();
            let reader = OfflineBlockReader::new(&tables[q[1]]);
            let mut seen = Vec::new();
            let largest = match q[1] {
                "assigned" => Some(41),
                "zero" => Some(0),
                _ => None,
            };
            let published = q[3].parse().unwrap();
            let at = if latest {
                ReadAt::latest(published)
            } else {
                ReadAt::at(published)
            };
            let result = reader
                .lookup(&bytes(q[2]), at, largest, 1 << 20, |h| seen.push(h.offset))
                .unwrap_or_else(|e| panic!("{line} {e:?}"));
            if latest {
                assert_eq!(
                    reader
                        .lookup_table_latest(&bytes(q[2]), published, largest, 1 << 20)
                        .unwrap(),
                    result
                );
            }
            assert_eq!(seen, offsets(q[12]), "{line}");
            let point = match q[4] {
                "miss" => Point::Missing,
                "hit" => Point::Value {
                    sequence: q[5].parse().unwrap(),
                    value: bytes(q[7]),
                },
                "deleted" => Point::Deletion {
                    sequence: q[5].parse().unwrap(),
                    single: q[6] == "7",
                },
                _ => panic!("{line}"),
            };
            assert_eq!(result.point, point, "{line}");
            assert_eq!(
                result.covering_sequence,
                q[8].parse::<u64>().unwrap(),
                "{line}"
            );
            let (tag, seq, value) = match result.visible() {
                Point::Missing => ("miss", None, &[][..]),
                Point::Deletion { sequence, .. } => ("deleted", Some(sequence), &[][..]),
                Point::Value { sequence, value } => ("hit", Some(sequence), value),
            };
            assert_eq!(
                (tag, seq, value),
                (q[9], q[10].parse().ok(), bytes(q[11]).as_slice()),
                "{line}"
            );
            count += 1;
        }
    }
    assert_eq!(count, 707 + 72 + 876 + 72 + 656);
}

#[test]
fn point_seek_refuses_invalid_restarts_order_and_tags() {
    fn row(bytes: &mut Vec<u8>, prefix: u8, suffix: &[u8], seq: u64, ty: u8, size: u8) {
        bytes.extend([prefix, suffix.len() as u8 + 8, size]);
        bytes.extend(suffix);
        bytes.extend(((seq << 8) | u64::from(ty)).to_le_bytes());
        bytes.extend(std::iter::repeat_n(0, size as usize));
    }
    fn finish(mut b: Vec<u8>, dir: &[u32]) -> Vec<u8> {
        for pos in dir {
            b.extend(pos.to_le_bytes());
        }
        b.extend((dir.len() as u32).to_le_bytes());
        b
    }
    let check = |data: &[u8]| seek(data, &mut vec![], b"abc", 2, None);
    let mut b = Vec::new();
    row(&mut b, 0, b"abc", 3, 1, 1);
    let pos = b.len() as u32;
    row(&mut b, 3, b"", 2, 1, 0);
    let good = finish(b.clone(), &[0]);
    assert_eq!(
        check(&good),
        Ok(Some(Point::Value {
            sequence: 2,
            value: vec![]
        }))
    );
    for i in 0..good.len() {
        assert!(check(&good[..i]).is_err(), "cut {i}");
    }
    for dir in [
        &[1][..],
        &[0, pos],
        &[0, 0],
        &[0, pos + 1],
        &[0, b.len() as u32],
    ] {
        assert_eq!(
            check(&finish(b.clone(), dir)),
            Err(LookupError::InvalidData)
        );
    }
    for (prefix, key, seq, ty, size, err) in [
        (0, b"abb".as_slice(), 4, 1, 0, LookupError::InvalidOrder),
        (3, b"", 2, 1, 0, LookupError::InvalidOrder),
        (3, b"", 3, 1, 0, LookupError::InvalidOrder),
        (3, b"", 1, 2, 0, LookupError::UnsupportedValueType(2)),
        (3, b"", 1, 0, 1, LookupError::InvalidData),
        (3, b"", 1, 7, 1, LookupError::InvalidData),
        (12, b"", 1, 1, 0, LookupError::InvalidData),
    ] {
        let mut bad = b.clone();
        row(&mut bad, prefix, key, seq, ty, size);
        assert_eq!(check(&finish(bad, &[0])), Err(err));
    }
}
