{
    use referral::index::insert::threshold::modify;
    for i in 0..120u64 {
        let (user, old) = pair(i);
        let copies = Copies {
            key: 103840,
            value: 103856,
        };
        let storage = TreeStorage {
            copies,
            address: [0; 7],
            code: core::array::from_fn(|j| 21928 + j as u64),
            split: [None, Some(741)],
        };
        for name in [&old[..], "a0000", "z0000", "p1000"] {
            let (mut state, mut heap) = (h, m.clone());
            let prior = referral::index::insert::occupied::modify(
                &mut state,
                user,
                name,
                u64::MAX,
                &mut heap,
                copies,
                [None; 2],
            );
            assert_eq!(prior, Ok(NeedsStorageOrTree));
            assert_eq!((state, &heap), (h, &m));
            if INTERNAL.contains(&i) {
                continue;
            }
            let result = modify(&mut state, user, name, u64::MAX, &mut heap, storage).unwrap();
            if result == NeedsStorageOrTree {
                assert_eq!((state, &heap), (h, &m));
                println!("skip");
                continue;
            }
            assert_eq!(result, Complete(Status::Accepted));
            let mut bad = storage;
            bad.copies.key = 100000;
            let mut check = m.clone();
            let mut header = h;
            assert_eq!(
                modify(&mut header, user, name, 0, &mut check, bad),
                Err(SnapshotError::InvalidLayout)
            );
            assert_eq!((header, &check), (h, &m));
            if heap.contains_key(&741) {
                bad = storage;
                bad.split[1] = None;
                assert_eq!(
                    modify(&mut header, user, name, 0, &mut check, bad),
                    Ok(NeedsStorageOrTree)
                );
                assert_eq!((header, &check), (h, &m));
            }
            for b in &state[248..] {
                print!("{b:02x}");
            }
            for (id, v) in heap {
                print!(" {id}=");
                for b in v {
                    print!("{b:02x}");
                }
            }
            println!();
        }
    }
}
