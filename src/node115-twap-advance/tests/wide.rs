use node115_twap_advance::{
    Moment, Tracker,
    detail::{Request, wide::*},
};
use std::collections::BTreeMap;

fn request() -> Request {
    Request {
        asset: 1,
        total: 120,
        price: 500,
        duration: 59.9995,
        flags: [3, 4, 5],
        user: [8; 20],
        id: 10,
        due: Moment::new(719168, 3, 2).unwrap(),
        time: [(1970 << 13) | (2 << 4), 0, 999999999],
    }
}

#[test]
fn invalid_replacement_preserves_started_order() {
    let mut tracker = Tracker::default();
    let mut events = Vec::new();
    let mut r = request();
    let mut market = Spot {
        pairs: &[[1, 0], [0, 1]],
        decimals: &[[2, 0], [9, 5]],
        links: &BTreeMap::from([(0, 42)]),
        sides: &BTreeMap::from([(42, [1, 0])]),
    };
    market
        .start_with_event(&mut tracker, &mut events, r)
        .unwrap();
    let e = &events[0];
    assert_eq!(
        (e.tag, e.status, e.id, e.time, e.user),
        (4, 1 << 63, 10, r.time, r.user)
    );
    let d = &e.detail;
    assert_eq!(d.name, b"#421");
    assert_eq!(
        (d.total, d.price, d.minutes, d.millis, d.flags),
        (1.2, Some(0.5), 1, 86400999, [5, 3, 4])
    );
    r.total = 999;
    r.asset = 0;
    assert_eq!(
        market.start_with_event(&mut tracker, &mut events, r),
        Err(Error::Precision)
    );
    r.asset = 2;
    r.total = 0;
    r.price = 0;
    assert_eq!(
        market.start_with_event(&mut tracker, &mut events, r),
        Err(Error::Pair)
    );
    market.decimals = &[];
    r.asset = 1;
    assert_eq!(market.describe(&r, 0, 1, 0), Err(Error::Token));
    assert_eq!(market.describe(&r, 0, 0, 100000000).unwrap().value, 1.);
    r.price = 1;
    assert_eq!(
        market.start_with_event(&mut tracker, &mut events, r),
        Err(Error::Token)
    );
    assert_eq!(
        (
            events.len(),
            tracker.queue.len(),
            tracker.users[&r.user][&r.id].total
        ),
        (1, 1, 120)
    );
}
