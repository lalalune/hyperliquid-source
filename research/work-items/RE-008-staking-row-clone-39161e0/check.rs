#[test]
fn independent_copy() {
    use std::mem::offset_of;
    assert_eq!(size_of::<Input>(), 88);
    assert_eq!(offset_of!(Input, head), 0);
    assert_eq!(offset_of!(Input, events), 32);
    assert_eq!(offset_of!(Input, tail), 64);
    for n in [0, 1, 11, 12, 64, 65] {
        for tree in [false, true] {
            let entries = (0..n).map(|k| {
                (
                    k,
                    Source {
                        tag: 2,
                        extra: k,
                        record: Record {
                            head: Some(k),
                            words: [0; 4],
                            list: vec![k],
                            pair: [k; 2],
                            hashes: Some(vec![[k as u8; 32]]),
                            tail: [0; 11],
                        },
                    },
                )
            });
            let mut head = VecDeque::with_capacity(n as usize);
            head.extend(0..n);
            if n > 1 {
                let first = head.pop_front().unwrap();
                head.push_back(first);
            }
            let original = Input {
                tail: (0..n).map(|k| (k, ())).collect(),
                head,
                events: if tree {
                    L1Map::Large(entries.collect())
                } else {
                    L1Map::Small(entries.collect())
                },
            };
            let mut copy = duplicate(&original);
            assert_eq!(copy.head, original.head);
            assert_eq!(copy.tail, original.tail);
            if n == 0 {
                continue;
            }
            copy.head[0] = 99;
            copy.tail.clear();
            assert_ne!(copy.head, original.head);
            assert_eq!(original.tail.len(), n as usize);
            let (a, b) = match (&original.events, &mut copy.events) {
                (L1Map::Small(a), L1Map::Small(b)) => (&a[0].1, &mut b[0].1),
                (L1Map::Large(a), L1Map::Large(b)) => (&a[&0], b.get_mut(&0).unwrap()),
                _ => panic!(),
            };
            b.record.list[0] = 7;
            b.record.hashes.as_mut().unwrap()[0][0] = 8;
            assert_eq!(a.record.list[0], 0);
            assert_eq!(a.record.hashes.as_ref().unwrap()[0][0], 0);
        }
    }
}
