{
    use referral::index::insert::threshold::modify;
    for &i in INTERNAL {
        let (user, old) = pair(i);
        let storage = TreeStorage {
            copies: Copies {
                key: 100000 + 32 * N,
                value: 100016 + 32 * N,
            },
            address: [0; 7],
            code: core::array::from_fn(|j| 20008 + 16 * N + j as u64),
            split: [None, Some(501 + 2 * N)],
        };
        for name in [&old[..], "a0000", "z0000", "p1000"] {
            let (mut state, mut heap) = (h, m.clone());
            let taken = pair((i + 1) % N).1;
            assert_eq!(
                modify(&mut state, user, &taken, 42, &mut heap, storage),
                Ok(Complete(Status::CodeTaken))
            );
            assert_eq!((state, &heap), (h, &m));
            let result = modify(&mut state, user, name, u64::MAX, &mut heap, storage).unwrap();
            if result == NeedsStorageOrTree {
                assert_eq!((state, &heap), (h, &m));
                println!("skip");
                continue;
            }
            assert_eq!(result, Complete(Status::Accepted));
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
