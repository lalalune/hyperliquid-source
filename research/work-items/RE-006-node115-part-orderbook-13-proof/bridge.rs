//! Exercise the real orderbook secondary removal and finish continuation together.
use node115_orderbook::twap::secondary_take::{self, Record, Secondary, Taken};
use node115_orderbook::twap_finish::{
    Builder, Route, Stop, StoredBody, Tracker, prepare_secondary,
};

fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let route = match fields.next().unwrap() {
            "spot" => Route::Spot,
            "perp" => Route::Perpetual,
            _ => unreachable!(),
        };
        let asset: u64 = fields.next().unwrap().parse().unwrap();
        let count: u64 = fields.next().unwrap().parse().unwrap();
        let mut body = std::array::from_fn(|i| i as u8);
        body[..8].copy_from_slice(&(!asset).to_le_bytes());
        body[8] = (asset & 1) as u8;
        body[16..24].copy_from_slice(&asset.to_le_bytes());
        let mut corrupt = body;
        corrupt[8] = 2;
        assert!(Record::new(corrupt).is_none());
        let user = [13; 20];
        let id = u64::MAX;
        let mut live = Tracker::default();
        live.insert(user, id, StoredBody::new([0; 104]).unwrap());
        let mut map = Secondary::new();
        map.entry(user)
            .or_default()
            .insert(id, Record::new(body).unwrap());
        let Taken::Secondary(hit) = secondary_take::prepare(
            &mut map,
            &mut live,
            user,
            id,
            route,
            count,
            [7; 12],
            vec![3, 4],
        )
        .unwrap() else {
            panic!("live lookup")
        };
        let result = prepare_secondary(
            *hit.record.bytes(),
            hit.user,
            hit.id,
            route,
            count,
            hit.moment,
            hit.reason,
        );
        assert!(map.is_empty() && live.contains(&user, id));
        match result {
            Err(Stop::MarketOutOfRange { index }) => println!("bound {index}"),
            Err(Stop::Missing) => panic!("lost record"),
            Ok(p) => {
                assert_eq!(p.body, body);
                match (p.builder, p.market_index) {
                    (Builder::SpotTag0, None) => println!("spot"),
                    (Builder::PerpetualTag0, Some(i)) => println!("perp {i}"),
                    _ => panic!("wrong handoff"),
                }
                let event = p.complete([9; 120]);
                assert_eq!((event.tag, event.user, event.id), (4, user, id));
                assert_eq!(
                    (event.status, event.moment, event.reason),
                    ([9; 120], [7; 12], vec![3, 4])
                );
            }
        }
    }
}
