// MIT. The fixture harness may materialize these small, fixed test rows.
// The production data_layout and prefix recognizer borrow their inputs.
use super::data_entries::read_data_entries;
use super::footer::TableFooter;
use super::index_policy::IndexKind;
use super::stored_block::StoredBlockError;
use super::{BlockHandle, OfflineBlockReader};
use crate::data_block_hash_index::{HashIndex, HashIndexBuilder, LookupHint};
use node115_block_handle_codec::decode_varint64;
use std::cmp::Reverse;
mod hash;
mod properties;

fn fields(name: &str) -> Vec<Vec<String>> {
    std::fs::read_to_string(name)
        .unwrap()
        .lines()
        .map(|s| s.split_ascii_whitespace().map(String::from).collect())
        .collect()
}
fn bytes(s: &str) -> Vec<u8> {
    if s == "-" {
        return vec![];
    }
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn number(s: &str) -> u64 {
    s.parse().unwrap()
}
fn handle(row: &[String], j: usize) -> BlockHandle {
    BlockHandle {
        offset: number(&row[j]),
        size: number(&row[j + 1]),
    }
}
fn key(d: &[u8]) -> (&[u8], Reverse<u64>) {
    let (u, tag) = d.split_last_chunk::<8>().unwrap();
    (u, Reverse(u64::from_le_bytes(*tag)))
}

#[test]
fn registered_transforms() {
    let mut recognized = 0;
    let mut total = 0;
    for row in fields("aux.txt").iter().filter(|r| r[0] == "name") {
        let name = bytes(&row[1]);
        let key = b"rocksdb.prefix.extractor.name";
        assert!(name.len() < 128);
        let mut frame = vec![0, key.len() as u8, name.len() as u8];
        frame.extend(key);
        frame.extend(name);
        frame.extend([0, 0, 0, 0, 1, 0, 0, 0]);
        let h = BlockHandle {
            offset: 0,
            size: frame.len() as u64,
        };
        frame.extend([0; 5]);
        let footer = TableFooter {
            format_version: 5,
            checksum_type: 0,
            metaindex: BlockHandle {
                offset: frame.len() as u64,
                size: 0,
            },
            index: BlockHandle::default(),
        };
        let props = properties::read(
            &OfflineBlockReader::new(&frame),
            &footer,
            Some(h),
            None,
            128,
        )
        .unwrap();
        assert_eq!(props.known_prefix, row[3] == "1", "{row:?}");
        recognized += u32::from(props.known_prefix);
        total += 1;
    }
    assert!(total >= 29 && recognized >= 14);
    println!("{recognized} of {total} registry cases returned an extractor");
}

#[derive(Default, Debug)]
struct Counts {
    blocks: usize,
    annex: usize,
    ordered: usize,
    collision: usize,
    empty: usize,
    restart: usize,
    may_continue: usize,
    stop: usize,
    different: usize,
    rows: usize,
    hit: usize,
    deleted: usize,
    miss: usize,
}

// Input rows are decoded using the existing standalone binary data decoder
// after removing only the optional annex. Record the source restart index
// for each row independently of the writer's configured restart interval.
fn decode<'a>(
    block: &'a [u8],
    id: &str,
    at: &[String],
    seeks: &[Vec<String>],
    counts: &mut Counts,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let (body, directory) = hash::data_layout(block).unwrap();
    let n = directory.len() / 4;
    let end = body.len() + directory.len();
    let hashed = at[5] == "1";
    assert_eq!(body.as_ptr(), block.as_ptr());
    assert_eq!(directory.as_ptr(), block[body.len()..].as_ptr());
    assert_eq!(n, number(&at[4]) as usize);
    assert_eq!(end, number(&at[6]) as usize);
    assert_eq!(hashed, end + 4 != block.len());
    let mut binary = block[..end].to_vec();
    binary.extend((n as u32).to_le_bytes());
    assert_eq!(hash::data_layout(&binary), Some((body, directory)));
    let decoded = read_data_entries(&binary).unwrap();
    let mut builder = HashIndexBuilder::new(0.75);
    let mut restart = Vec::new();
    let mut location = 0;
    let mut offsets = directory
        .chunks_exact(4)
        .map(|raw| u32::from_le_bytes(raw.try_into().unwrap()) as usize)
        .peekable();
    let mut range = 0usize;
    for (i, (k, _)) in decoded.iter().enumerate() {
        if offsets.peek() == Some(&location) {
            offsets.next();
            if i != 0 {
                range += 1;
            }
        }
        restart.push(range);
        builder.add(key(k).0, range as u64);
        if i != 0 {
            assert!(key(&decoded[i - 1].0) < key(k));
        }
        let (_, p) = decode_varint64(body, location).unwrap();
        let (suffix, p) = decode_varint64(body, p).unwrap();
        let (value, p) = decode_varint64(body, p).unwrap();
        location = p + (suffix + value) as usize;
    }
    assert!(offsets.next().is_none() && location == body.len() && range + 1 == n);
    let map = hashed.then(|| {
        counts.annex += 1;
        assert!(read_data_entries(block).is_err());
        let (prefix, map) = HashIndex::split_from(&block[..block.len() - 4]).unwrap();
        assert_eq!(prefix.len(), end);
        let mut reencoded = Vec::new();
        builder.append_to(&mut reencoded);
        assert_eq!(reencoded, &block[end..block.len() - 4]);
        // Malformed restart hint and impossible bucket counts.
        let mut bad = block.to_vec();
        bad[end] = n as u8;
        assert!(hash::data_layout(&bad).is_none());
        let size = bad.len();
        for count in [0u16, 65535] {
            bad.copy_from_slice(block);
            bad[size - 6..size - 4].copy_from_slice(&count.to_le_bytes());
            assert!(hash::data_layout(&bad).is_none());
        }
        map
    });
    counts.blocks += 1;
    for s in seeks.iter().filter(|r| r[1] == id && r[2] == at[2]) {
        let user = bytes(&s[3]);
        let target = (&user[..], Reverse((number(&s[4]) << 8) | 22));
        let hint = map.map(|m| m.lookup(&user));
        let (value, interval) = match hint {
            None => {
                counts.ordered += 1;
                ("-".to_string(), None)
            }
            Some(LookupHint::Collision) => {
                counts.collision += 1;
                ("254".to_string(), None)
            }
            Some(LookupHint::Empty) => {
                counts.empty += 1;
                ("255".to_string(), Some(n - 1))
            }
            Some(LookupHint::Restart(i)) => {
                counts.restart += 1;
                (i.to_string(), Some(usize::from(i)))
            }
        };
        assert_eq!(value, s[5]);
        let lower = decoded.iter().position(|(k, _)| key(k) >= target);
        // Native SeekForGet consumes through the first key of a subsequent
        // interval when the selected interval has no lower-bound match.
        let candidate = match interval {
            None => lower,
            Some(j) => decoded
                .iter()
                .enumerate()
                .position(|(i, (k, _))| restart[i] > j || restart[i] == j && key(k) >= target),
        };
        let may = interval.is_none() || candidate.is_none_or(|i| key(&decoded[i].0).0 == user);
        let chosen = |which: Option<usize>| which.map_or(&[][..], |i| decoded[i].0.as_slice());
        assert_eq!(s[6] == "1", may, "{s:?}");
        assert_eq!(bytes(&s[7]), chosen(candidate), "{s:?}");
        assert_eq!(bytes(&s[8]), chosen(lower), "{s:?}");
        counts.different += usize::from(lower != candidate);
        if may {
            counts.may_continue += 1;
        } else {
            counts.stop += 1;
        }
    }
    decoded.into_iter().map(|(k, v)| (k, v.to_vec())).collect()
}

#[test]
fn native_tables() {
    let locations = fields("blocks.txt");
    let seeks = fields("seeks.txt");
    let input = fields("rows.txt");
    let lookups = fields("lookups.txt");
    let mut counts = Counts::default();
    let mut tables = 0;
    for f in fields("fixtures.txt") {
        let id = &f[1];
        let data = bytes(&f[7]);
        let reader = OfflineBlockReader::new(&data);
        let footer = TableFooter::read_block_based(&data).unwrap();
        assert_eq!(footer.format_version, number(&f[2]) as u32);
        assert_eq!(footer.checksum_type, number(&f[3]) as u8);
        let raw = |h: BlockHandle| {
            let stored = reader.read_stored_block(h, footer.checksum_type).unwrap();
            assert_eq!(stored.compression, 0);
            stored.payload
        };
        let meta = read_data_entries(raw(footer.metaindex)).unwrap();
        let find = |name: &[u8]| {
            meta.iter().find(|(k, _)| k == name).map(|(_, v)| {
                let (offset, p) = decode_varint64(v, 0).unwrap();
                let (size, p) = decode_varint64(v, p).unwrap();
                assert_eq!(p, v.len());
                BlockHandle { offset, size }
            })
        };
        let p =
            properties::read(&reader, &footer, find(b"rocksdb.properties"), None, 4096).unwrap();
        let main = locations
            .iter()
            .find(|x| &x[1] == id && x[0] == "index")
            .unwrap();
        assert_eq!(footer.index, handle(main, 2));
        assert!(!raw(footer.index).is_empty());
        assert_eq!(p.index.kind as u64, number(&main[4]));
        assert_eq!(p.index.includes_sequence, main[5] == "1");
        assert_eq!(p.index.full_values, main[6] == "1");
        assert_eq!(p.known_prefix, main[7] != "nullptr");
        assert_eq!(p.known_prefix, p.index.kind == IndexKind::Hash);
        for label in [b"rocksdb.hashindex.prefixes", b"rocksdb.hashindex.metadata"] {
            let h = find(label);
            assert_eq!(h.is_some(), p.known_prefix);
            if let Some(h) = h {
                assert!(!raw(h).is_empty());
            }
        }
        let mut rows = Vec::new();
        let mut next = 0;
        for at in locations.iter().filter(|x| &x[1] == id && x[0] == "block") {
            let h = handle(at, 2);
            assert_eq!(next, h.offset);
            next = h.offset + h.size + 5;
            rows.extend(decode(raw(h), id, at, &seeks, &mut counts));
        }
        assert_eq!(next < footer.index.offset, p.known_prefix);
        assert_eq!(rows.len(), number(&f[5]) as usize);
        assert!(rows.windows(2).all(|s| key(&s[0].0) < key(&s[1].0)));
        let expected = input.iter().filter(|row| &row[1] == id).collect::<Vec<_>>();
        assert_eq!(rows.len(), expected.len());
        for ((k, v), r) in rows.iter().zip(expected) {
            let (u, Reverse(tag)) = key(k);
            assert_eq!(u, bytes(&r[2]));
            assert_eq!(tag, number(&r[3]) << 8 | number(&r[4]));
            assert_eq!(*v, bytes(&r[5]));
            counts.rows += 1;
        }
        // Deliberately scan all recovered rows. This test is independent of
        // index routing, IO optimizations and optional hash hints.
        for q in lookups.iter().filter(|q| &q[1] == id) {
            let user = bytes(&q[2]);
            let snapshot = number(&q[3]);
            if let Some((k, v)) = rows.iter().find(|(k, _)| {
                let (u, Reverse(tag)) = key(k);
                u == user && tag >> 8 <= snapshot
            }) {
                let tag = key(k).1.0;
                assert_eq!(tag >> 8, number(&q[5]));
                assert_eq!(tag & 255, number(&q[6]));
                assert_eq!(*v, bytes(&q[7]));
                if tag & 255 == 1 {
                    counts.hit += 1;
                    assert_eq!(q[4], "hit");
                } else {
                    counts.deleted += 1;
                    assert_eq!(q[4], "deleted");
                }
            } else {
                assert_eq!(&q[4..8], ["miss", "-", "-", "-"]);
                counts.miss += 1;
            }
        }
        tables += 1;
    }
    println!("{tables} SSTs {counts:?}");
    assert_eq!(tables, 12);
    assert_eq!(counts.blocks, 63);
    assert_eq!(counts.annex, 55);
    assert_eq!(counts.rows, input.len());
    assert_eq!(counts.may_continue + counts.stop, seeks.len());
    assert_eq!(counts.hit + counts.miss + counts.deleted, lookups.len());
}
