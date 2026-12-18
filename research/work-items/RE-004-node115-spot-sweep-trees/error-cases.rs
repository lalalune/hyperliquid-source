#[test]
fn missing_payload() {
    assert_eq!(std::mem::align_of::<Failure>(), 16);
    for key in [0, u64::MAX] {
        for mask in 0..4 {
            let mut state = State {
                prefix: [0; 3],
                triggers: rows(mask & 1, [1; 20], L1Map::default()),
                running: rows(mask & 2, [1; 20], L1Map::default()),
            };
            let removed = both(&mut state, [2; 20], key);
            let Err(error @ Failure::E212) = &removed else {
                panic!("unexpected removal result")
            };
            let base = &removed as *const _ as usize;
            assert_eq!(error as *const _ as usize - base, 16);
            let mut events = Vec::new();
            signal(
                &mut state,
                &[2; 20],
                key,
                Reason::Text("absent".into()),
                &context(),
                &mut events,
            );
            assert_eq!(events.capacity(), 0);
        }
    }
    // Both ends of the 156-entry outer switch have owning payloads.
    for n in [0, 1, 128] {
        drop(Failure::E61(fail::S::A("x".repeat(n))));
        drop(Failure::E216(0, "y".repeat(n)));
        drop(Failure::E352(
            0,
            fail::Inner::I15(0, fail::T::T23(fail::S::U0)),
        ));
    }
}
