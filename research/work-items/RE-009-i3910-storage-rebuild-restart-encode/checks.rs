#[path = "../../../src/node115-db/src/block_reader/data_entries.rs"]
mod data_entries;
#[path = "../../../src/node115-db/src/block_reader/index_value.rs"]
mod index_value;
use index_value::restart_encode::RestartBlockEncoder as Builder;
use index_value::{IndexEntry, IndexValueEncoder};
use node115_block_handle_codec::{BlockHandle, decode_varint64};

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn prior_public_reference_fixtures() {
    let fixture = include_str!("../RE-009-sst-restart-block-115/expected.txt");
    for line in fixture.lines() {
        let (config, wire) = line.split_once(" wire=").unwrap();
        let interval = config
            .strip_prefix("interval=")
            .map(|s| s.parse().unwrap())
            .unwrap_or(2);
        let mut b = Builder::new(interval, true, false).unwrap();
        if config != "empty" {
            for key in [b"apple".as_slice(), b"apply", b"banana", b"band"] {
                b.append(key, &key[..1], b"ignored");
            }
        }
        assert_eq!(b.finish(), hex(wire), "{config}");
    }
}

#[test]
fn delta_header_and_restart_golden() {
    // Hand fixture: two-varint headers, absolute (100,10), delta +2,
    // absolute at restart (132,9). Restart is byte 10, not entry 2.
    let mut b = Builder::new(2, true, true).unwrap();
    let mut values = IndexValueEncoder::new(true, false);
    for (key, off, size, shared) in [(b"aa", 100, 10, 0), (b"ab", 115, 12, 1), (b"ac", 132, 9, 0)] {
        let c = values.encode(BlockHandle { offset: off, size }, b"");
        assert_eq!(b.append(key, &c.absolute, &c.delta), shared);
        assert_eq!(
            c.selected(shared),
            if shared == 0 { &c.absolute } else { &c.delta }
        );
    }
    assert_eq!(
        b.finish(),
        hex("00026161640a0101620400026163840109000000000a00000002000000")
    );
}

#[test]
fn optional_first_keys_and_zero_prefix() {
    let mut b = Builder::new(8, true, true).unwrap();
    let mut v = IndexValueEncoder::new(true, true);
    for (key, off, size, first) in [
        (b"aa", 100, 10, b"K".as_slice()),
        (b"ab", 115, 12, b""),
        (b"zz", 132, 9, b"XY"),
    ] {
        let c = v.encode(BlockHandle { offset: off, size }, first);
        b.append(key, &c.absolute, &c.delta);
    }
    // zz has no common prefix and therefore a full handle despite no restart.
    assert_eq!(
        b.finish(),
        hex("00026161640a014b010162040000027a7a8401090258590000000001000000")
    );
}

#[test]
fn prefix_boundary_empty_keys_and_flags() {
    for sharing in [false, true] {
        let mut b = Builder::new(10, sharing, true).unwrap();
        let mut seen = Vec::new();
        for key in [b"abc".as_slice(), b"ab", b"ab", b"", b"", b"axy"] {
            seen.push(b.append(key, b"A", b""));
        }
        assert_eq!(
            seen,
            if sharing {
                vec![0, 2, 2, 0, 0, 0]
            } else {
                vec![0; 6]
            }
        );
        let bytes = b.finish();
        assert_eq!(&bytes[bytes.len() - 8..], &[0, 0, 0, 0, 1, 0, 0, 0]);
    }
    assert!(Builder::new(0, true, true).is_none());
    assert!(Builder::new(-1, true, true).is_none());
    assert!(Builder::new(i32::MAX, true, true).is_some());
    let mut b = Builder::new(2, true, true).unwrap();
    b.append(b"a", b"A", b"unused");
    b.append(b"ab", b"B", b"");
    assert_eq!(b.finish(), hex("000161410101620000000001000000"));
}

fn read_index(
    block: &[u8],
    delta: bool,
    first: bool,
) -> Option<Vec<(Vec<u8>, BlockHandle, Vec<u8>)>> {
    let n = u32::from_le_bytes(block.get(block.len().checked_sub(4)?..)?.try_into().ok()?) as usize;
    if n == 0 {
        return None;
    }
    let end = block.len().checked_sub(n.checked_add(1)?.checked_mul(4)?)?;
    let restarts: Vec<_> = block[end..block.len() - 4]
        .chunks_exact(4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize)
        .collect();
    if restarts[0] != 0 || restarts.windows(2).any(|w| w[0] >= w[1]) {
        return None;
    }
    let mut pos = 0;
    let mut key = Vec::new();
    let mut previous = None;
    let mut result = Vec::new();
    let mut ri = 0;
    while pos < end {
        let start = pos;
        let (shared, p) = decode_varint64(&block[..end], pos)?;
        pos = p;
        let (suffix, p) = decode_varint64(&block[..end], pos)?;
        pos = p;
        let value_len = if delta {
            None
        } else {
            let (v, p) = decode_varint64(&block[..end], pos)?;
            pos = p;
            Some(v as usize)
        };
        let shared = usize::try_from(shared).ok()?;
        if restarts.get(ri) == Some(&start) {
            if shared != 0 {
                return None;
            }
            ri += 1;
        }
        if shared > key.len() {
            return None;
        }
        key.truncate(shared);
        let stop = pos.checked_add(usize::try_from(suffix).ok()?)?;
        key.extend_from_slice(block.get(pos..stop).filter(|_| stop <= end)?);
        pos = stop;
        let limit = value_len.map(|v| pos.checked_add(v)).unwrap_or(Some(end))?;
        let input = block.get(pos..limit).filter(|_| limit <= end)?;
        let (entry, remaining) = IndexEntry::read(
            input,
            if delta && shared != 0 { previous } else { None },
            first,
        )
        .ok()?;
        if value_len.is_some() && !remaining.is_empty() {
            return None;
        }
        pos += input.len() - remaining.len();
        if restarts.get(ri).is_some_and(|&r| r < pos) {
            return None;
        }
        previous = Some(entry.handle);
        result.push((
            key.clone(),
            entry.handle,
            entry.first_internal_key.unwrap_or_default().to_vec(),
        ));
    }
    if ri != n && !(result.is_empty() && restarts == [0]) {
        return None;
    }
    Some(result)
}

#[test]
fn composed_index_corpus_and_corruption_controls() {
    for interval in [1, 2, 3, 17, i32::MAX] {
        for sharing in [false, true] {
            for delta in [false, true] {
                for first in [false, true] {
                    let mut b = Builder::new(interval, sharing, delta).unwrap();
                    let mut v = IndexValueEncoder::new(delta, first);
                    let mut expected = Vec::new();
                    let mut offset = 100;
                    for i in 0..80_u64 {
                        let key = if i % 11 == 0 {
                            Vec::new()
                        } else {
                            format!("group-{}-{i:03}", i / 13).into_bytes()
                        };
                        let size = [0, 127, 128, 16383, 16384, 1, 255][i as usize % 7];
                        let handle = BlockHandle { offset, size };
                        let fk = vec![(i % 256) as u8; (i as usize * 17) % 140];
                        let c = v.encode(handle, &fk);
                        b.append(&key, &c.absolute, &c.delta);
                        expected.push((key, handle, if first { fk } else { Vec::new() }));
                        offset += size + 5;
                    }
                    let wire = b.finish();
                    assert_eq!(read_index(&wire, delta, first), Some(expected));
                    let mut damaged = wire.clone();
                    damaged[0] = 1;
                    assert!(read_index(&damaged, delta, first).is_none());
                    let mut damaged = wire.clone();
                    let len = damaged.len();
                    damaged[len - 4..].fill(0);
                    assert!(read_index(&damaged, delta, first).is_none());
                }
            }
        }
    }
    let full = hex("00026161640a014b010162040000027a7a8401090258590000000001000000");
    let mut bad = full.clone();
    bad[6] = 127;
    assert!(read_index(&bad, true, true).is_none());
    // Truncate the one-entry absolute/first-key encoding at each byte boundary,
    // preserving its footer: only the empty block is a valid prefix.
    let one = hex("00026161640a014b");
    for n in 1..one.len() {
        let mut bad = one[..n].to_vec();
        bad.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
        assert!(read_index(&bad, true, true).is_none(), "cut {n}");
    }
}

#[test]
fn ordinary_lengths_and_restart_boundaries() {
    for n in [0, 1, 127, 128, 16383, 16384] {
        let key = vec![b'x'; n];
        let val = vec![b'v'; n];
        let mut b = Builder::new(1, true, false).unwrap();
        b.append(&key, &val, b"unused");
        b.append(&key, &[], b"unused");
        let wire = b.finish();
        assert_eq!(
            data_entries::read_data_entries(&wire).unwrap(),
            vec![(key.clone(), val.as_slice()), (key, b"".as_slice())]
        );
        let mut bad = wire.clone();
        let len = bad.len();
        bad[len - 8] ^= 1;
        assert!(data_entries::read_data_entries(&bad).is_err());
    }
}

#[test]
fn shared_prefix_varint_boundaries() {
    for n in [127, 128, 16383, 16384] {
        let mut b = Builder::new(2, true, false).unwrap();
        let key = vec![b'q'; n];
        let mut next = key.clone();
        next.push(b'r');
        assert_eq!(b.append(&key, b"v", b""), 0);
        assert_eq!(b.append(&next, b"w", b""), n);
        assert_eq!(
            data_entries::read_data_entries(&b.finish()).unwrap(),
            vec![(key, b"v".as_slice()), (next, b"w".as_slice())]
        );
    }
}
