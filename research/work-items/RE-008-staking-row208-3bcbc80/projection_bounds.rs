fn sample(tag: u32, n: usize, nested: Option<usize>) -> Source {
    Source {
        tag,
        record: Record {
            head: if n == 0 { Tag::A } else { Tag::B },
            meta: std::ptr::null(),
            words0: 1,
            words1: 2,
            words2: 3,
            words3: 4,
            list: vec![11; n],
            pair0: 12,
            pair1: 13,
            hashes: nested.map(|k| Payload {
                vec: vec![[1, 2, 3, 4]; k],
                other: 19,
                bytes: [20; 20],
            }),
            stamp: 21,
            id: 22,
            flag: 23,
            name: [24; 16],
            suffix: 25,
            kind: 26,
            value: 27,
            small: 28,
        },
        extra: u64::MAX,
    }
}

#[test]
fn layout() {
    use std::mem::offset_of;
    assert_eq!(size_of::<(u64, Source)>(), 224);
    assert_eq!(size_of::<Option<(u64, Record)>>(), 208);
    assert_eq!(offset_of!(Source, record), 8);
    assert_eq!(offset_of!(Source, extra), 208);
    assert_eq!(offset_of!(Record, list), 48);
    assert_eq!(offset_of!(Record, hashes), 88);
    assert_eq!(offset_of!(Payload, other), 24);
    assert_eq!(offset_of!(Payload, bytes), 32);
    assert_eq!(offset_of!(Record, stamp), 144);
    assert_eq!(offset_of!(Record, id), 152);
    assert_eq!(offset_of!(Record, flag), 160);
    assert_eq!(offset_of!(Record, name), 161);
    assert_eq!(offset_of!(Record, kind), 178);
    assert_eq!(offset_of!(Record, value), 184);
    assert_eq!(offset_of!(Record, small), 192);
}

#[test]
fn selection_and_ownership() {
    for n in [0, 1, 4, 5] {
        for nested in [None, Some(0), Some(1), Some(5)] {
            let rows = BTreeMap::from([
                (7, sample(1, n, nested)),
                (8, sample(2, n, nested)),
                (9, sample(3, n, nested)),
                (10, sample(258, n, nested)),
            ]);
            let L1Map::Small(mut out) = project(Rows::Tree(rows.iter())) else {
                panic!()
            };
            assert_eq!(out.len(), 1);
            let (key, mut record) = out.pop_front().unwrap();
            assert_eq!(key, 8);
            let input = &rows[&key].record;
            assert_eq!(record.head, input.head);
            assert_eq!(
                [record.words0, record.words1, record.words2, record.words3],
                [1, 2, 3, 4]
            );
            assert_eq!(record.list, input.list);
            assert_eq!(record.small, 28);
            assert_eq!(record.hashes.as_ref().map(|h| h.vec.len()), nested);
            if n > 0 {
                record.list[0] = 42;
                assert_eq!(input.list[0], 11);
            }
            if let Some(mut payload) = record.hashes {
                assert_eq!((payload.other, payload.bytes), (19, [20; 20]));
                if !payload.vec.is_empty() {
                    payload.vec[0][0] = 42;
                    assert_eq!(input.hashes.as_ref().unwrap().vec[0][0], 1);
                }
            }
        }
    }
}

#[test]
fn wrapped_ring() {
    for n in [0, 1, 4, 5, 64, 65] {
        let mut ring = VecDeque::with_capacity(70);
        for k in 0..70 {
            ring.push_back((k, sample(if k < n { 2 } else { 0 }, 0, None)));
        }
        for _ in 0..35 {
            let r = ring.pop_front().unwrap();
            ring.push_back(r);
        }
        assert!(!ring.as_slices().1.is_empty());
        let keys = match project(Rows::Ring(ring.iter())) {
            L1Map::Small(d) => d.into_iter().map(|r| r.0).collect::<Vec<_>>(),
            L1Map::Large(t) => t.into_keys().collect(),
        };
        assert_eq!(keys, (0..n).collect::<Vec<_>>());
    }
}
