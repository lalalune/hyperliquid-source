#[test]
fn priority_and_cleanup() {
    for mask in 0..16 {
        let address = [7; 20];
        let id = u64::MAX;
        let request = Request {
            pair: 0,
            lots: 325,
            seconds: 119.99975,
            price: 6250,
            reduce: false,
            random: true,
            side: true,
        };
        let trigger = Trigger {
            level: 12500,
            above: true,
            request,
            time: id,
            user: [11; 20],
        };
        let running = Running {
            request,
            time: id,
            executed: 150,
            notional: 275000000,
            rest: [0; 20],
            user: [12; 20],
        };
        let mut state = State {
            prefix: [0; 3],
            triggers: rows(mask & 1, address, rows(mask & 2, id, trigger)),
            running: rows(mask & 4, address, rows(mask & 8, id, running)),
        };
        let mut events = Vec::new();
        let mut ctx = context();
        for i in 0..2 {
            ctx.meta.outcomes = i;
            signal(
                &mut state,
                &address,
                id,
                Reason::Text(i.to_string()),
                &ctx,
                &mut events,
            );
            assert!(state.triggers.is_empty());
            assert_eq!(state.running.is_empty(), i == 1);
            assert_eq!(events.len(), i as usize + 1);
            let Event::Signal {
                detail,
                key,
                time,
                user,
            } = events.last().unwrap()
            else {
                panic!()
            };
            let base = events.last().unwrap() as *const Event as usize;
            assert_eq!(detail as *const Detail as usize - base, 8);
            assert_eq!(&detail.view.key as *const Vec<u8> as usize - base, 24);
            assert_eq!(&detail.reason as *const Reason as usize - base, 128);
            assert_eq!(key as *const u64 as usize - base, 152);
            assert_eq!(time as *const [u32; 3] as usize - base, 160);
            assert_eq!(user as *const Address as usize - base, 172);
            assert_eq!((*key, *time, *user), (id, ctx.time, address));
            let Reason::Text(text) = &detail.reason else {
                panic!()
            };
            assert_eq!(text, &i.to_string());
            let view = &detail.view;
            assert_eq!((view.time, view.minutes, view.size), (id, 2, 3.25));
            assert!(view.side && view.random && !view.reduce);
            assert_eq!(view.limit, Some(6.25));
            if i == 0 {
                assert_eq!(view.user, [11; 20]);
                assert_eq!(view.key, b"PURR/USDC");
                assert_eq!(
                    (view.done, view.usd, view.trigger),
                    (0., 0., Some((12.5, true)))
                );
            } else {
                assert_eq!(view.user, [12; 20]);
                assert_eq!(view.key, b"#731");
                assert_eq!((view.done, view.usd, view.trigger), (1.5, 2.75, None));
            }
        }
        // A repeated miss must not attempt a view conversion.
        ctx.meta.pairs.clear();
        signal(&mut state, &address, id, Reason::Empty, &ctx, &mut events);
        assert_eq!(events.len(), 2);
    }
}

fn rows<K: Ord, V>(tree: u8, key: K, value: V) -> L1Map<K, V> {
    if tree == 0 {
        L1Map::Small([(key, value)].into())
    } else {
        L1Map::Large([(key, value)].into())
    }
}

#[test]
fn owned_row_boundaries() {
    fn rows(case: usize) -> Rows {
        match case {
            0 => None,
            1 => Some(Vec::new()),
            2 => Some(Vec::with_capacity(3)),
            _ => Some(vec![[u64::MAX; 4]; 2]),
        }
    }
    fn portion(case: usize) -> Portion<InnerRows> {
        let inner = match case % 9 {
            0 => None,
            n @ 1..=4 => Some(Side::A([0; 4], rows(n - 1).into())),
            n => Some(Side::B([0; 4], rows(n - 5).into())),
        };
        Portion {
            inner,
            rest: [0; 9],
            outer: std::mem::ManuallyDrop::new(rows(case / 9)),
        }
    }
    let mut all = Vec::new();
    for case in 0..36 {
        let item = Pair {
            head: [0; 7],
            a: portion(case),
            gap: [0; 17],
            b: portion(35 - case),
            tail: [0; 17],
        };
        let base = &item as *const Pair as usize;
        for (offset, part) in [(56, &item.a), (352, &item.b)] {
            assert_eq!(part as *const _ as usize - base, offset);
            assert_eq!(&part.outer as *const _ as usize - base, offset + 136);
            if let Some(Side::A(_, buf) | Side::B(_, buf)) = &part.inner {
                assert_eq!(&buf.capacity as *const _ as usize - base, offset + 40);
                assert_eq!(&buf.ptr as *const _ as usize - base, offset + 48);
                assert!(buf.capacity == isize::MIN || buf.capacity >= buf.len as isize);
            }
        }
        all.push(item);
    }
    drop(Event::Many(all));
    drop(Event::Many(Vec::new()));
}

#[test]
fn alternative_cleanup_layouts() {
    use std::mem::ManuallyDrop;
    for n in [0, 1, 12, 144] {
        let text = || "x".repeat(n);
        let four = Unknown::A(ManuallyDrop::new(Four(
            text(), 0, text(), 0, text(), text(), [0; 5],
        )));
        let base = &four as *const _ as usize;
        let Unknown::A(x) = &four else { unreachable!() };
        for (offset, s) in [(0, &x.0), (32, &x.2), (64, &x.4), (88, &x.5)] {
            assert_eq!(s as *const _ as usize - base, offset);
            assert_eq!(s.len(), n);
        }
        drop(Event::Opaque(four));
        let map = || (0..n as u64).map(|k| (k, ())).collect::<Set>();
        let two = Unknown::C(ManuallyDrop::new(Two(text(), text(), 0, map(), map())));
        let base = &two as *const _ as usize;
        let Unknown::C(x) = &two else { unreachable!() };
        assert_eq!(&x.0 as *const _ as usize - base, 8);
        assert_eq!(&x.1 as *const _ as usize - base, 32);
        for (offset, m) in [(64, &x.3), (88, &x.4)] {
            assert_eq!(m as *const _ as usize - base, offset);
            assert_eq!(m.len(), n);
        }
        drop(Event::Opaque(two));
    }
    drop(Event::Opaque(Unknown::B));
    drop(Event::Opaque(Unknown::D));
}
