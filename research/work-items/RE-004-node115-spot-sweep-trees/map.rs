#[test]
fn event_map_cleanup() {
    use std::collections::VecDeque;

    type Entries = L1Map<Address, Vec<u64>>;
    type Item = (Address, Vec<u64>);
    assert_eq!(size_of::<Item>(), 48);
    assert_eq!(std::mem::offset_of!(Item, 1), 24);

    fn release(map: Entries, count: usize) {
        let event = Event::Map(map);
        let Event::Map(inner) = &event else {
            unreachable!()
        };
        let base = &event as *const Event as usize;
        assert_eq!(inner as *const Entries as usize - base, 8);
        assert_eq!(inner.len(), count);
        drop(event);
    }

    for n in [0, 1, 2, 11, 12, 32, 64, 144] {
        let entry = |i: usize| {
            let value = match i % 3 {
                0 => Vec::new(),
                1 => Vec::with_capacity(3),
                _ => vec![0, u64::MAX],
            };
            ([i as u8; 20], value)
        };
        release(Entries::Large((0..n).map(entry).collect()), n);
        let mut ring = VecDeque::with_capacity(n.max(1));
        if n > 0 {
            ring.push_front(entry(0));
            ring.extend((1..n).map(entry));
            assert_eq!(ring.as_slices().0.len(), 1);
            assert_eq!(ring.as_slices().1.len(), n - 1);
        }
        release(Entries::Small(ring), n);
    }
    release(Entries::new(), 0);
}

#[test]
fn recursive_event_layout() {
    assert_eq!(size_of::<Prefix>(), 168);
    assert_eq!(std::mem::offset_of!(Prefix, 1), 24);
    assert_eq!(std::mem::offset_of!(Prefix, 2), 48);
    assert_eq!(std::mem::offset_of!(Prefix, 3), 72);
    let leaf = || Prefix("a".into(), String::new(), vec![], "z".into(), [0; 9]);
    for count in [0, 1, 2, 16] {
        let tree = || {
            let mut root = leaf();
            root.2 = (0..count).map(|_| leaf()).collect();
            if let Some(first) = root.2.first_mut() {
                first.2.push(leaf());
            }
            root
        };
        for kind in 0..4 {
            let rows = || match kind {
                0 => None,
                1 => Some(vec![]),
                2 => Some(Vec::with_capacity(3)),
                _ => Some(vec![[1; 4]]),
            };
            for arm in [
                Single::A(Short(tree(), rows())),
                Single::B(Long(tree(), rows(), 0)),
                Single::C,
            ] {
                let event = Event::One(arm);
                let base = &event as *const Event as usize;
                let (prefix, tail, offset) = match &event {
                    Event::One(Single::A(Short(p, r))) => (p, r, 16),
                    Event::One(Single::B(Long(p, r, _))) => (p, r, 8),
                    Event::One(Single::C) => continue,
                    _ => unreachable!(),
                };
                assert_eq!(prefix as *const Prefix as usize - base, offset);
                assert_eq!(tail as *const Rows as usize - base, offset + 168);
                assert_eq!(prefix.2.len(), count);
                drop(event);
            }
        }
    }
}
