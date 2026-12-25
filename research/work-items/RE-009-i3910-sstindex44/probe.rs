// MIT. This test wrapper compiles the real child and the existing #115 primitives.
#![forbid(unsafe_code)]
#[allow(dead_code)]
mod index_policy;
#[allow(dead_code)]
mod index_value;
mod block_contents {
    pub mod index;
}
use block_contents::index::{IndexLookupError::*, select_index_handle as seek};
use index_policy::{IndexKind::*, IndexPolicy};
use node115_block_handle_codec::{BlockHandle, encode_varint64};

fn bytes(hex: &str) -> Vec<u8> {
    if hex == "-" {
        return Vec::new();
    }
    assert!(hex.len().is_multiple_of(2));
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}
fn handle(offset: u64, size: u64) -> BlockHandle {
    BlockHandle { offset, size }
}
fn policy(seq: bool, full: bool, first: bool) -> IndexPolicy {
    IndexPolicy {
        includes_sequence: seq,
        full_values: full,
        kind: if first { BinaryWithFirstKey } else { Binary },
    }
}
#[test]
fn native_queries() {
    let fixtures = std::fs::read_to_string("fixtures.txt").unwrap();
    let reads = std::fs::read_to_string("lookups.txt").unwrap();
    let mut total = (0, 0, 0, 0);
    for row in fixtures.lines() {
        let f: Vec<_> = row.split_whitespace().collect();
        assert_eq!(f.len(), 12);
        let p = policy(f[7] == "1", f[8] == "1", f[9] == "3");
        let end = f[4].parse().unwrap();
        let index = bytes(f[11]);
        let mut n = 0;
        let mut hit = 0;
        let mut skip = 0;
        for query in reads.lines() {
            let q: Vec<_> = query.split_whitespace().collect();
            if f[1] != q[1] {
                continue;
            }
            assert_eq!(q.len(), 8);
            let want = (q[4] != "-").then(|| handle(q[4].parse().unwrap(), q[5].parse().unwrap()));
            assert_eq!(q[7].split(',').next(), Some(q[4]));
            let got = seek(&index, p, &bytes(q[2]), q[3].parse().unwrap(), end);
            assert_eq!(got, Ok(want), "{query}");
            n += 1;
            hit += usize::from(q[6] != "-");
            skip += usize::from(got.unwrap().is_none());
        }
        println!("{} queries={n} hits={hit} no_handle={skip}", f[1]);
        total.0 += 1;
        total.1 += n;
        total.2 += hit;
        total.3 += skip;
    }
    println!("total {total:?}");
    assert_eq!((total.0, total.1, total.2), (10, 415, 105));
}

fn finish(mut body: Vec<u8>, offsets: &[u32]) -> Vec<u8> {
    for offset in offsets {
        body.extend(offset.to_le_bytes());
    }
    body.extend((offsets.len() as u32).to_le_bytes());
    body
}
fn key(user: &[u8], seq: u64, tag: u8) -> Vec<u8> {
    [user, &(seq << 8 | tag as u64).to_le_bytes()].concat()
}
fn append(buf: &mut Vec<u8>, prefix: u8, suffix: &[u8], raw: &[u8], full: bool) {
    buf.push(prefix);
    buf.push(suffix.len().try_into().unwrap());
    if full {
        buf.push(raw.len().try_into().unwrap());
    }
    buf.extend(suffix);
    buf.extend(raw);
}
#[test]
fn delta_is_conditioned_on_nonzero_prefix() {
    let p = policy(false, false, false);
    let mut b = vec![];
    append(&mut b, 0, b"aa", &[0, 9], false);
    append(&mut b, 1, b"b", &[3], false); // -2
    append(&mut b, 0, b"c", &[26, 11], false); // absolute despite not a restart
    append(&mut b, 1, b"e", &[8], false); // +4
    let i = finish(b.clone(), &[0]);
    for (target, off, len) in [
        (b"aa", 0, 9),
        (b"ab", 14, 7),
        (b"bb", 26, 11),
        (b"ce", 42, 15),
    ] {
        assert_eq!(seek(&i, p, target, 0, 62), Ok(Some(handle(off, len))));
    }
    assert_eq!(seek(&i, p, b"aa", 0, 61), Err(InvalidHandle));
    for x in [17, 19, 127] {
        let mut bad = i.clone();
        bad[9] = x; // zero or underflowing length
        assert_eq!(seek(&bad, p, b"", 0, u64::MAX), Err(InvalidHandle));
    }
    let mut wrap = vec![0, 1, b'a', 0];
    encode_varint64(u64::MAX - 20, &mut wrap);
    append(&mut wrap, 1, b"b", &[60], false);
    assert_eq!(
        seek(&finish(wrap, &[0]), p, b"", 0, u64::MAX),
        Err(InvalidHandle)
    );
    assert_eq!(seek(&finish(b, &[0, 6]), p, b"", 0, 62), Err(Malformed));
}
#[test]
fn strict_restarts_bounds_and_empty() {
    let p = policy(false, true, false);
    let run = |i: &[u8]| seek(i, p, b"a", 0, 100);
    assert_eq!(run(&finish(vec![], &[0])), Ok(None));
    for offsets in [&[][..], &[1], &[0, 0], &[0, 1]] {
        assert_eq!(run(&finish(vec![], offsets)), Err(Malformed));
    }
    for bad in [
        &[][..],
        &[1],
        &[0, 0, 0, 0],
        &[1, 0, 0, 128],
        &[255, 255, 255, 127],
    ] {
        assert_eq!(run(bad), Err(Malformed));
    }
    let mut b = vec![];
    append(&mut b, 0, b"a", &[0, 9], true);
    append(&mut b, 0, b"z", &[88, 7], true);
    let ok = finish(b.clone(), &[0, 6]);
    assert_eq!(run(&ok), Ok(Some(handle(0, 9))));
    assert_eq!(seek(&ok, p, b"z", 0, 100), Ok(Some(handle(88, 7))));
    assert_eq!(seek(&ok, p, b"a", 0, 99), Err(InvalidHandle));
    for r in [
        &[0, 0][..],
        &[0, 1],
        &[0, 5],
        &[0, 7],
        &[0, 12],
        &[0, 13],
        &[0, 6, 6],
        &[0, 6, 3],
    ] {
        assert_eq!(run(&finish(b.clone(), r)), Err(Malformed));
    }
    for raw in [
        &[0, 1, 2, b'a', 0][..],
        &[0, 1, 1, b'b', 0],
        &[0, 1, 3, b'b', 0, 3, 4],
        &[0, 1, 2, b'a', 0, 128],
        &[0, 255, 255, 255, 255, 15, 2, b'a', 0, 3],
        &[128, 128, 128, 128, 16, 0, 2, 0, 3],
    ] {
        assert_eq!(run(&finish(raw.to_vec(), &[0])), Err(Malformed));
    }
    let mut big = vec![0, 1, 11, b'a'];
    encode_varint64(u64::MAX, &mut big);
    big.push(5);
    assert_eq!(run(&finish(big, &[0])), Err(InvalidHandle));
    for (i, x, e) in [
        (0, 1, Malformed),
        (6, 1, Malformed),
        (7, 32, Malformed),
        (8, 3, Malformed),
        (9, b'a', InvalidOrder),
        (9, b'0', InvalidOrder),
        (10, 13, InvalidHandle),
        (11, 0, InvalidHandle),
    ] {
        let mut bad = ok.clone();
        bad[i] = x;
        assert_eq!(run(&bad), Err(e));
    }
    for k in [Hash, Partitioned] {
        assert_eq!(
            seek(&ok, IndexPolicy { kind: k, ..p }, b"", 0, 100),
            Err(UnsupportedKind(k))
        );
    }
    assert_eq!(seek(&ok, p, b"", 1 << 56, 100), Err(InvalidSequence));
}
#[test]
fn internal_seek_and_trailer_crossings() {
    let p = policy(true, true, false);
    let mut b = vec![];
    let keys = [
        key(b"a", 16, 1),
        key(b"a", 9, 1),
        key(b"a", 0, 1),
        key(b"a\x01", 8, 1),
        key(b"b", 5, 1),
    ];
    let mut old = vec![];
    for (n, k) in keys.iter().enumerate() {
        let shared = old.iter().zip(k).take_while(|(x, y)| x == y).count();
        append(
            &mut b,
            shared as u8,
            &k[shared..],
            &[20 * n as u8, 15],
            true,
        );
        old = k.clone();
    }
    let index = finish(b.clone(), &[0]);
    for (snapshot, pos) in [(17, 0), (16, 0), (15, 20), (9, 20), (8, 40), (0, 40)] {
        assert_eq!(
            seek(&index, p, b"a", snapshot, 100),
            Ok(Some(handle(pos, 15)))
        );
    }
    assert_eq!(seek(&index, p, b"a\x01", 8, 100), Ok(Some(handle(60, 15))));
    assert_eq!(seek(&index, p, b"b", 4, 100), Ok(None));
    let mut x = vec![];
    append(&mut x, 0, &key(b"u", 3, 0x16), &[0, 1], true);
    append(&mut x, 1, &key(b"", 3, 1), &[6, 1], true);
    assert_eq!(
        seek(&finish(x, &[0]), p, b"u", 3, 12),
        Ok(Some(handle(0, 1)))
    );
    for k in [key(b"a", 17, 1), key(b"a", 16, 1), key(b"", 0, 1)] {
        let mut bad = vec![];
        append(&mut bad, 0, &keys[0], &[0, 15], true);
        append(&mut bad, 0, &k, &[20, 15], true);
        assert_eq!(seek(&finish(bad, &[0]), p, b"", 0, 40), Err(InvalidOrder));
    }
    for short in 0..8 {
        let mut bad = vec![];
        append(&mut bad, 0, &vec![b'a'; short], &[0, 15], true);
        assert_eq!(seek(&finish(bad, &[0]), p, b"", 0, 40), Err(Malformed));
    }
}
#[test]
fn first_key_contract() {
    for full in [false, true] {
        let p = policy(false, full, true);
        let run = |first: &[u8], target: &[u8]| {
            let mut b = vec![];
            for (sep, k, offset) in [
                (b"b", &key(b"a", 0, 1)[..], 0),
                (b"e", first, 10),
                (b"z", &key(b"x", 0, 1)[..], 20),
            ] {
                append(
                    &mut b,
                    0,
                    sep,
                    &[&[offset, 5, k.len() as u8][..], k].concat(),
                    full,
                );
            }
            seek(&finish(b, &[0]), p, target, 0, 30)
        };
        assert_eq!(run(&key(b"d", 3, 1), b"c"), Ok(None));
        assert_eq!(run(&key(b"d", 3, 1), b"d"), Ok(Some(handle(10, 5))));
        assert_eq!(run(&key(b"d", 3, 1), b"b"), Ok(Some(handle(0, 5))));
        assert_eq!(run(&key(b"e", 1, 1), b"e"), Ok(Some(handle(10, 5))));
        for k in [b"a", b"b", b"f"] {
            assert_eq!(run(&key(k, 1, 1), b"a"), Err(InvalidOrder));
        }
        for n in 0..8 {
            assert_eq!(run(&vec![b'x'; n], b"a"), Err(Malformed));
        }
    }
}

#[test]
fn native_snapshots() {
    let data = std::fs::read_to_string("sequences.txt").unwrap();
    let mut cases = 0;
    let mut count = 0;
    let mut it = data.lines().skip(9);
    while let Some(row) = it.next() {
        let f: Vec<_> = row.split_whitespace().collect();
        assert_eq!(f[0], "index");
        let p = policy(true, f[1].parse::<u32>().unwrap() < 4, f[2] == "1");
        let end = f[4].parse().unwrap();
        let index = bytes(f[5]);
        for line in it.by_ref().take(112) {
            let q: Vec<_> = line.split_whitespace().collect();
            assert_eq!(q[0], "seek");
            let got = seek(&index, p, &bytes(q[1]), q[2].parse().unwrap(), end);
            let want = (q[3] != "-").then(|| handle(q[3].parse().unwrap(), q[4].parse().unwrap()));
            assert_eq!(got, Ok(want), "{line} v={} first={}", f[1], f[2]);
            count += 1;
        }
        cases += 1;
    }
    assert_eq!((cases, count), (8, 896));
    println!("{cases} logical indexes, {count} native seeks");
}
