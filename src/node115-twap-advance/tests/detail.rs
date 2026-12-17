use node115_twap_advance::{Moment, Tracker, detail::*};

fn request() -> Request {
    Request {
        asset: 29999,
        total: 1234,
        price: 5000,
        duration: 59.9995,
        flags: [1, 0, 7],
        user: [11; 20],
        id: u64::MAX,
        due: Moment::new(719_168, 3, 2).unwrap(),
        time: [(1970 << 13) | (2 << 4), 0, 999_999_999],
    }
}

#[test]
fn append_then_replace_at_last_local_index() {
    let mut tracker = Tracker::default();
    let mut events = Vec::new();
    let mut name = *b"abc";
    let mut r = request();
    for expected in 1..=2 {
        let assets = vec![
            Asset {
                name: &name,
                decimals: 3
            };
            10_000
        ];
        start_with_event(
            &mut tracker,
            &mut events,
            Market {
                group: 2,
                assets: &assets,
            },
            r,
        )
        .unwrap();
        assert_eq!(tracker.queue.len(), expected);
        let entry = tracker.queue.peek().unwrap().0;
        assert_eq!((entry.days, entry.seconds, entry.nanos), (719168, 3, 2));
        let order = tracker.users[&r.user][&r.id];
        assert_eq!((order.counter, order.total, order.filled), (1, r.total, 0));
        assert_eq!(events.len(), expected);
        r.total += 1;
        name[0] = b'x';
    }
    assert_eq!(
        events[0],
        Started {
            tag: 4,
            status: 1 << 63,
            id: r.id,
            user: r.user,
            time: r.time,
            detail: Detail {
                price: Some(5.),
                name: b"abc".to_vec(),
                marker: 2,
                total: 1.234,
                filled: 0.,
                value: 0.,
                minutes: 1,
                millis: 86400999,
                user: r.user,
                flags: [7, 1, 0]
            }
        }
    );
    assert_eq!(events[1].detail.name, b"xbc");
}

#[test]
fn divergent_paths_leave_existing_order_and_event_untouched() {
    let mut tracker = Tracker::default();
    let mut events = Vec::new();
    let market = Market {
        group: 3,
        assets: &[Asset {
            name: b"",
            decimals: 7,
        }],
    };
    let mut r = request();
    r.asset = 30000;
    r.price = 0;
    r.time = [0; 3];
    start_with_event(&mut tracker, &mut events, market, r).unwrap();
    assert_eq!(events[0].detail.millis, 0);
    assert_eq!(events[0].detail.price, None);
    r.total = 0;
    r.price = 1;
    for (asset, error) in [
        (30000, DetailError::PricePrecision),
        (30001, DetailError::MissingAsset),
        (20000, DetailError::MissingAsset),
    ] {
        r.asset = asset;
        assert_eq!(
            start_with_event(&mut tracker, &mut events, market, r),
            Err(error)
        );
        assert_eq!(
            (
                events.len(),
                tracker.queue.len(),
                tracker.users[&r.user][&r.id].total
            ),
            (1, 1, 1234)
        );
    }
    r.price = 0;
    assert_eq!(
        describe(market, &r, 0, 1, 0),
        Err(DetailError::MissingAsset)
    );
    let d = describe(market, &r, 0, 0, 1).unwrap();
    assert!(d.name.is_empty());
    assert_eq!((d.total, d.filled, d.value), (0., 0., 0.000001));
}
