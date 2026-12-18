fn populated(mask: u8) -> State {
    fn sorted<K: Ord, V, const N: usize>(tree: u8, items: [(K, V); N]) -> L1Map<K, V> {
        if tree != 0 {
            L1Map::Large(items.into())
        } else {
            // End the first contiguous span after one entry.
            let mut ring = std::collections::VecDeque::with_capacity(N);
            let mut input = items.into_iter();
            ring.push_front(input.next().unwrap());
            ring.extend(input);
            assert_eq!(ring.as_slices().0.len(), 1);
            L1Map::Small(ring)
        }
    }
    let request = Request {
        pair: 0,
        lots: 325,
        seconds: 119.99975,
        price: 6250,
        reduce: false,
        random: true,
        side: true,
    };
    let trigger = |time| Trigger {
        level: 12500,
        above: true,
        request,
        time,
        user: [11; 20],
    };
    let running = |time| Running {
        request,
        time,
        executed: 150,
        notional: 275000000,
        rest: [0; 20],
        user: [12; 20],
    };
    let triggers = |t| sorted(mask & 2, [(0, trigger(t)), (u64::MAX, trigger(t + 1))]);
    let active = |t| sorted(mask & 8, [(0, running(t)), (3, running(t + 1))]);
    State {
        prefix: [8, 7, u64::MAX],
        triggers: sorted(mask & 1, [([1; 20], triggers(40)), ([2; 20], triggers(50))]),
        running: sorted(mask & 4, [([0; 20], active(60)), ([1; 20], active(70))]),
    }
}

#[test]
fn sweep_order_and_repeat() {
    assert_eq!(std::mem::offset_of!(State, triggers), 0x38);
    assert_eq!(std::mem::offset_of!(State, running), 0x18);
    assert_eq!(size_of::<(Address, u64)>(), 32);
    assert_eq!(std::mem::offset_of!((Address, u64), 1), 24);
    assert_eq!(size_of::<(Address, L1Map<u64, Running>)>(), 56);
    assert_eq!(size_of::<(u64, Trigger)>(), 96);
    assert_eq!(size_of::<(u64, Running)>(), 112);
    let ctx = context();
    for mask in 0..16 {
        let mut state = populated(mask);
        let mut events = vec![Event::None];
        sweep(&mut state, &ctx, &mut events);
        assert_eq!(state.prefix, [8, 7, 0]);
        assert!(state.triggers.is_empty() && state.running.is_empty());
        assert_eq!(events.len(), 9);
        assert!(matches!(events[0], Event::None));
        let expected = [
            (1, 0, 40),
            (1, u64::MAX, 41),
            (2, 0, 50),
            (2, u64::MAX, 51),
            (0, 0, 60),
            (0, 3, 61),
            (1, 0, 70),
            (1, 3, 71),
        ];
        for (event, (account, id, stamp)) in events[1..].iter().zip(expected) {
            let Event::Signal {
                user,
                key,
                time,
                detail,
            } = event
            else {
                panic!()
            };
            assert_eq!((*user, *key, *time), ([account; 20], id, ctx.time));
            assert_eq!(detail.view.time, stamp);
            assert_eq!(detail.view.trigger.is_some(), stamp < 60);
            assert!(matches!(detail.reason, Reason::Cancel));
        }
        state.prefix[2] = 9;
        sweep(&mut state, &ctx, &mut events);
        assert_eq!(state.prefix, [8, 7, 0]);
        assert_eq!(events.len(), 9);
    }
}

#[test]
fn sweep_interrupted_before_clear() {
    let mut state = populated(0);
    let mut events = Vec::new();
    let mut ctx = context();
    ctx.meta.pairs.clear();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        sweep(&mut state, &ctx, &mut events);
    }));
    assert!(result.is_err());
    assert!(events.is_empty());
    assert_eq!(state.prefix, [8, 7, u64::MAX]);
    let first = state.triggers.get(&[1; 20]).unwrap();
    assert!(first.get(&0).is_none() && first.get(&u64::MAX).is_some());
    assert!(state.running.get(&[1; 20]).unwrap().get(&0).is_some());
}
