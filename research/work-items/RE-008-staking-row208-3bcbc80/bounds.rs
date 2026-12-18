fn item(marker: u64) -> Record {
    Record {
        head: Some(marker),
        words: [marker; 4],
        list: vec![marker],
        pair: [marker; 2],
        hashes: Some(vec![[marker as u8; 32]]),
        tail: [marker; 11],
    }
}

#[test]
fn size_and_threshold() {
    assert_eq!(size_of::<Rows<u64, Source>>(), 72);
    assert_eq!(size_of::<(u64, Source)>(), 224);
    assert_eq!(size_of::<(u64, Record)>(), 208);
    assert_eq!(std::mem::offset_of!(Record, list), 48);
    assert_eq!(std::mem::offset_of!(Record, hashes), 88);
    for n in [0, 1, 2, 19, 20, 21, 63, 64, 65, 128] {
        let mut rows = VecDeque::new();
        for k in (0..n).rev() {
            rows.push_back((
                k,
                Source {
                    tag: 2,
                    record: item(k),
                    extra: 0,
                },
            ));
            rows.push_back((
                k,
                Source {
                    tag: 2,
                    record: item(k + 1),
                    extra: 0,
                },
            ));
            rows.push_back((
                k,
                Source {
                    tag: 1,
                    record: item(200),
                    extra: 0,
                },
            ));
        }
        let result = project(Rows::Ring(rows.iter()));
        let keys = match result {
            L1Map::Small(d) => {
                assert!(n <= 64);
                d.into_iter().collect::<Vec<_>>()
            }
            L1Map::Large(m) => {
                assert!(n > 64);
                m.into_iter().collect()
            }
        };
        assert_eq!(keys.len(), n as usize);
        for (i, (key, row)) in keys.into_iter().enumerate() {
            assert_eq!(key, i as u64);
            assert_eq!(row.head, Some(key + 1));
            assert_eq!(row.list, [key + 1]);
            assert_eq!(row.hashes.unwrap()[0], [(key + 1) as u8; 32]);
        }
    }
}

#[test]
fn tree_projection() {
    let tree = BTreeMap::from([(
        9,
        Source {
            tag: 2,
            record: item(3),
            extra: 0,
        },
    )]);
    let L1Map::Small(d) = project(Rows::Tree(tree.iter())) else {
        panic!()
    };
    assert_eq!(d[0].0, 9);
    assert_eq!(d[0].1.head, Some(3));
}
