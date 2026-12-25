// MIT. Drive the actual visitor from the logical bytes of the native data
// blocks. The read trace is compared only after deciding when to continue.
#![forbid(unsafe_code)]
#[allow(dead_code)]
mod index_policy;
#[allow(dead_code)]
mod index_value;
mod block_contents {
    pub mod index;
    use super::index_policy::{IndexKind::*, IndexPolicy};
    use index::{IndexLookupError::*, advance, length, select_index_handle, visit_index_handles};
    use node115_block_handle_codec::BlockHandle;
    use std::cmp::Reverse;
    use std::collections::BTreeMap;

    fn hex(s: &str) -> Vec<u8> {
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
            return vec![];
        }
        s.split(',').map(|x| x.parse().unwrap()).collect()
    }
    // Only these trusted fixtures, with native checksum/structure checks and
    // point values (sequence 0, type 1). No generic data-block API here.
    fn exhausted(data: &[u8], user: &[u8], snapshot: u64, value: &mut Vec<u8>) -> bool {
        let (entries, count) = data.split_last_chunk::<4>().unwrap();
        let mut rest = &entries[..entries.len() - 4 * u32::from_le_bytes(*count) as usize];
        let target = (user, Reverse(snapshot << 8 | 0x16));
        let mut key = Vec::new();
        let mut initial = true;
        while !rest.is_empty() {
            let prefix = length(&mut rest).unwrap();
            let n = length(&mut rest).unwrap();
            let m = length(&mut rest).unwrap();
            let (suffix, tail) = rest.split_at(n);
            let (payload, tail) = tail.split_at(m);
            let current = advance(&mut key, prefix, suffix, true, initial, None).unwrap();
            assert_eq!(current.1.0, 1);
            initial = false;
            if current >= target {
                if current.0 == user {
                    value.extend(payload);
                }
                return false;
            }
            rest = tail;
        }
        true
    }
    #[test]
    fn all_native_read_traces() {
        let fixtures = std::fs::read_to_string("fixtures.txt").unwrap();
        let entries = std::fs::read_to_string("entries.txt").unwrap();
        let queries = std::fs::read_to_string("lookups.txt").unwrap();
        let control = std::fs::read_to_string("skip.txt").unwrap();
        let mut skipped = BTreeMap::new();
        for line in control.lines() {
            let q: Vec<_> = line.split_whitespace().collect();
            assert!(skipped.insert((q[1], q[2], q[3]), offsets(q[4])).is_none());
        }
        let mut counts = [0; 3];
        let (mut hits, mut requests, mut each, mut later) = (0, 0, 0, 0);
        for row in fixtures.lines() {
            let f: Vec<_> = row.split_whitespace().collect();
            let policy = IndexPolicy {
                includes_sequence: f[7] == "1",
                full_values: f[8] == "1",
                kind: if f[9] == "3" {
                    BinaryWithFirstKey
                } else {
                    Binary
                },
            };
            let index = hex(f[11]);
            let end = f[4].parse().unwrap();
            let mut blocks = BTreeMap::new();
            for line in entries.lines() {
                let b: Vec<_> = line.split_whitespace().collect();
                if b[1] == f[1] {
                    let start = b[4].parse::<u64>().unwrap();
                    let size = b[5].parse::<u64>().unwrap();
                    assert!(blocks.insert(start, (size, hex(b[8]))).is_none());
                }
            }
            let mut counts_here = [0; 3];
            let (mut first_gap, mut successor_gap) = (0, 0);
            for line in queries.lines() {
                let q: Vec<_> = line.split_whitespace().collect();
                if q[1] != f[1] {
                    continue;
                }
                let user = hex(q[2]);
                let snapshot = q[3].parse().unwrap();
                let mut reads = vec![];
                let mut value = vec![];
                let mut asked = false;
                visit_index_handles(&index, policy, &user, snapshot, end, |h| {
                    assert!(reads.len() < blocks.len());
                    if !reads.is_empty() {
                        assert!(asked)
                    }
                    reads.push(h.offset);
                    let (size, data) = blocks.get(&h.offset).unwrap();
                    assert_eq!(*size, h.size);
                    asked = exhausted(data, &user, snapshot, &mut value);
                    requests += usize::from(asked);
                    asked
                })
                .unwrap();
                let initial = select_index_handle(&index, policy, &user, snapshot, end).unwrap();
                assert_eq!(initial.map(|h| h.offset).as_ref(), reads.first());
                assert_eq!(reads, offsets(q[7]), "{line}");
                assert_eq!(value, hex(q[6]), "{line}");
                if policy.has_first_key() {
                    let unguarded = skipped.remove(&(q[1], q[2], q[3])).unwrap();
                    assert!(unguarded.starts_with(&reads));
                    if unguarded != reads {
                        assert!(value.is_empty());
                        assert_eq!(unguarded.len(), reads.len() + 1);
                        if reads.is_empty() {
                            first_gap += 1;
                        } else {
                            assert!(asked);
                            assert_eq!(reads.len(), 1);
                            successor_gap += 1;
                        }
                    }
                }
                counts_here[reads.len()] += 1;
                counts[reads.len()] += 1;
                hits += usize::from(!value.is_empty());
            }
            println!(
                "{} 0/1/2 reads={counts_here:?} first_gap={first_gap} successor_gap={successor_gap}",
                f[1]
            );
            each += first_gap;
            later += successor_gap;
        }
        assert!(skipped.is_empty());
        assert_eq!(counts, [40, 279, 96]);
        assert_eq!((hits, each, later), (105, 20, 24));
        println!(
            "415 queries, 471 visits, {hits} hits, {requests} exhausted, {each} first gaps, {later} successor gaps"
        );
    }

    fn full(keys: &[(&[u8], u64)], seq: bool, first: bool) -> Vec<u8> {
        let mut buf = vec![];
        for (ordinal, (user, n)) in keys.iter().enumerate() {
            let internal = [*user, &(n << 8 | 1).to_le_bytes()].concat();
            let sep = if seq { &internal[..] } else { user };
            let mut value = vec![ordinal as u8 * 10, 5];
            if first {
                value.push(internal.len() as u8);
                value.extend(&internal);
            }
            buf.extend([0, sep.len() as u8, value.len() as u8]);
            buf.extend(sep);
            buf.extend(value);
        }
        buf.extend([0, 0, 0, 0, 1, 0, 0, 0]);
        buf
    }
    #[test]
    fn bounded_visits_and_late_failure() {
        let p = IndexPolicy {
            includes_sequence: false,
            full_values: true,
            kind: Binary,
        };
        let good = full(&[(b"a", 0), (b"b", 0), (b"c", 0), (b"d", 0)], false, false);
        for limit in 1..=5 {
            let mut seen = vec![];
            visit_index_handles(&good, p, b"b", 0, 40, |h| {
                seen.push(h.offset);
                seen.len() < limit
            })
            .unwrap();
            assert_eq!(seen, &[10, 20, 30][..limit.min(3)]);
        }
        let mut bad = good.clone();
        bad[21] = b'b'; // later key regresses after a successful read
        for (block, end, error) in [(&bad, 40, InvalidOrder), (&good, 39, InvalidHandle)] {
            let mut count = 0;
            let got = visit_index_handles(block, p, b"a", 0, end, |h| {
                count += 1;
                assert_eq!(h, BlockHandle { offset: 0, size: 5 });
                false
            });
            assert_eq!(count, 1);
            assert_eq!(got, Err(error));
            assert_eq!(select_index_handle(block, p, b"a", 0, end), Err(error));
        }
        visit_index_handles(&good, p, b"x", 0, 40, |_| panic!("past end")).unwrap();
        visit_index_handles(&full(&[], false, false), p, b"", 0, 0, |_| panic!("empty")).unwrap();
    }
    #[test]
    fn same_user_successor_and_guarded_tail() {
        let p = IndexPolicy {
            includes_sequence: true,
            full_values: true,
            kind: BinaryWithFirstKey,
        };
        let keys: [(&[u8], u64); 4] = [(b"a", 12), (b"a", 7), (b"b", 3), (b"z", 0)];
        let index = full(&keys, true, true);
        for (snap, expected) in [
            (15, vec![0, 10]),
            (12, vec![0, 10]),
            (10, vec![10]),
            (6, vec![]),
        ] {
            let mut seen = vec![];
            visit_index_handles(&index, p, b"a", snap, 40, |h| {
                seen.push(h.offset);
                true
            })
            .unwrap();
            assert_eq!(seen, expected);
        }
        for (user, expected) in [(&b""[..], vec![]), (&b"a"[..], vec![0, 10])] {
            let mut seen = vec![];
            let got = visit_index_handles(&index, p, user, 15, 39, |h| {
                seen.push(h.offset);
                true
            });
            assert_eq!(seen, expected);
            assert_eq!(got, Err(InvalidHandle));
        }
    }
}
