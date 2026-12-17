#[test]
fn start_across_promotion() {
    #[cfg(narrow)]
    let ctx = Context {
        rows: vec![],
        opaque: [Pad::uninit(); 7],
        group: 1,
    };
    #[cfg(wide)]
    let ctx = Context {
        pairs: vec![Pair(0, 1, [Pad::uninit(); 2])],
        tokens: vec![
            Token([Pad::uninit(); 72], 2, 0, [Pad::uninit(); 270]),
            Token([Pad::uninit(); 72], 9, 5, [Pad::uninit(); 270]),
        ],
        gap: [Pad::uninit(); 3],
        links: Pad::new(2),
    };
    let mut tracker = empty_tracker();
    let mut events = Vec::new();
    let ids = (0..64).rev().chain([32, u64::MAX, 32]);
    for (step, id) in ids.enumerate() {
        let due = Due(fixed_due().0, 100 - step as u32, 7);
        start(
            &mut tracker,
            Request {
                params: Params(
                    [0, 0, (step as f64).to_bits(), 0],
                    [0, 1],
                    step % 2 == 0,
                    [0; 5],
                ),
                context: &ctx,
                events: &mut events,
                id,
                time: Time((1970 << 13) | 32, 0, 999999999),
                due,
                user: [8; 20],
            },
        );
        assert_eq!((events.len(), tracker.0.len()), (step + 1, step + 1));
        assert_eq!(tracker.0.peek(), Some(&Reverse(Key(due, [8; 20], id))));
        let order = stored(&tracker.1, id).unwrap();
        assert_eq!(
            (order.due, order.user, order.millis),
            (due, [8; 20], 86400999)
        );
        assert_eq!((order.counter, order.filled, order.other), (1, 0, 0));
        assert_eq!(order.params.0[2], (step as f64).to_bits());
        assert_eq!(order.params.2, step % 2 == 0);
        if step <= 64 {
            let Users::Small(q) = &tracker.1 else {
                panic!()
            };
            assert!(q
                .iter()
                .map(|x| x.0)
                .eq(63u64.saturating_sub(step as u64)..64));
        } else {
            let Users::Large(m) = &tracker.1 else {
                panic!()
            };
            assert!(m.keys().copied().eq((0..64).chain([u64::MAX])));
        }
    }
    for (step, id) in (0..64)
        .rev()
        .chain([32, u64::MAX, 32])
        .collect::<Vec<_>>()
        .into_iter()
        .enumerate()
        .rev()
    {
        assert_eq!(
            tracker.0.pop(),
            Some(Reverse(Key(
                Due(fixed_due().0, 100 - step as u32, 7),
                [8; 20],
                id
            )))
        );
    }
}
