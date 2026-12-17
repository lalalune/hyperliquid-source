fn fixed_due() -> Due {
    Due(NonZeroI32::new((1970 << 13) | 96).unwrap(), 3, 2)
}

#[test]
fn packed_priority() {
    let mut queue = Queue::new();
    let mut expected = Vec::new();
    // Cross signed date and unsigned subfield boundaries. Distinguish the last user byte.
    for date in [1, -1] {
        for second in [u32::MAX, 0] {
            for nanos in [u32::MAX, 0] {
                for suffix in [255, 0] {
                    for id in [u64::MAX, 0, 1 << 63, 0] {
                        let mut user = [8; 20];
                        user[19] = suffix;
                        let stamp = Due(NonZeroI32::new(date).unwrap(), second, nanos);
                        queue.push(Reverse(Key(stamp, user, id)));
                        expected.push((date, second, nanos, suffix, id));
                    }
                }
            }
        }
    }
    expected.sort();
    for wanted in expected {
        let Reverse(Key(Due(d, s, n), u, id)) = queue.pop().unwrap();
        assert_eq!((d.get(), s, n, u[19], id), wanted);
    }
    assert!(queue.pop().is_none());
}
