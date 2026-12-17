#[path = "../wide_event.rs"]
mod wide_event;

use node115_twap_advance::{
    Moment, Tracker,
    detail::{
        Request,
        wide::{Error, Spot},
    },
};
use std::collections::BTreeMap;

#[test]
fn absent_price_preserves_round_result_and_present_price_replaces_it() {
    let spot = Spot {
        pairs: &[[0, 1]],
        decimals: &[[2, 0], [0, 5]],
        links: &BTreeMap::new(),
        sides: &BTreeMap::new(),
    };
    let mut tracker = Tracker::default();
    let mut events = Vec::new();
    let mut request = Request {
        asset: 0,
        total: 125,
        price: 0,
        duration: 0.,
        flags: [1, 0, 1],
        user: std::array::from_fn(|i| i as u8),
        id: 123,
        due: Moment::new(719168, 3, 2).unwrap(),
        time: [(1970 << 13) | (2 << 4), 0, 999999999],
    };
    let mut out = [0xa5; 712];
    for (duration, price, expected, minutes) in [
        (-0.00049, 0, -0.0_f64, 0),
        (-0.0005, 0, -1., 0),
        (59.99949, 0, 59999., 0),
        (59.9995, 0, 60000., 1),
        (1e18, 0, 1e21, u64::MAX / 60000),
        (f64::INFINITY, 0, f64::INFINITY, 0),
        (59.9995, 500, 0.5, 1),
    ] {
        request.duration = duration;
        request.price = price;
        wide_event::start_into(&spot, &mut tracker, &mut events, request, &mut out).unwrap();
        assert_eq!(out[8..16], u64::from(price != 0).to_le_bytes());
        assert_eq!(out[16..24], expected.to_le_bytes());
        assert_eq!(out[88..96], minutes.to_le_bytes());
        println!(
            "row {}",
            out.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
    }
    let saved = out;
    request.asset = 1;
    assert_eq!(
        wide_event::start_into(&spot, &mut tracker, &mut events, request, &mut out),
        Err(Error::Pair)
    );
    assert_eq!(saved, out);
    assert_eq!((events.len(), tracker.queue.len()), (7, 7));
}
