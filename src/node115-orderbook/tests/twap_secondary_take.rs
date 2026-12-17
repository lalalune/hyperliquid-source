use node115_orderbook::twap::secondary_take::{Record, Secondary, Taken, prepare, take_secondary};
use node115_twap_finish::{Builder, Route, Stop, StoredBody, Tracker};
use std::collections::BTreeMap;
fn record(seed: u8) -> Record {
    let mut b = std::array::from_fn(|i| seed.wrapping_add(i as u8));
    b[8] = seed & 1;
    Record::new(b).unwrap()
}
fn live_body(asset: u64) -> StoredBody {
    let mut b = [0; 0x68];
    b[..8].copy_from_slice(&asset.to_le_bytes());
    StoredBody::new(b).unwrap()
}
#[test]
fn secondary_precedes_live_and_market_validation_for_both_routes() {
    for route in [Route::Spot, Route::Perpetual] {
        for id in [0, 1, u64::MAX] {
            let user = [7; 20];
            let expected = record(31);
            let mut map = Secondary::from([(user, BTreeMap::from([(id, expected.clone())]))]);
            let mut live = Tracker::default();
            live.insert(user, id, live_body(u64::MAX));
            let got = prepare(&mut map, &mut live, user, id, route, 0, [9; 12], vec![1]).unwrap();
            let Taken::Secondary(got) = got else {
                panic!("secondary must win")
            };
            assert_eq!(got.record, expected);
            assert_eq!(got.user, user);
            assert_eq!(got.id, id);
            assert_eq!(got.moment, [9; 12]);
            assert_eq!(got.reason, vec![1]);
            assert!(!map.contains_key(&user));
            assert!(live.contains(&user, id));
        }
    }
}
#[test]
fn empty_secondary_user_pruned_on_miss_before_live_fallback() {
    let user = [5; 20];
    let mut map = Secondary::from([(user, BTreeMap::new())]);
    let mut live = Tracker::default();
    live.insert(user, 9, live_body(10_000));
    let Taken::Live(got) = prepare(
        &mut map,
        &mut live,
        user,
        9,
        Route::Perpetual,
        2,
        [4; 12],
        vec![8],
    )
    .unwrap() else {
        panic!()
    };
    assert!(!map.contains_key(&user));
    assert!(!live.contains_user(&user));
    assert_eq!(got.builder, Builder::PerpetualTag1);
    assert_eq!(got.market_index, Some(1));
    assert_eq!(got.moment, [4; 12]);
    assert_eq!(got.reason, vec![8]);
}
#[test]
fn misses_preserve_other_records_and_live_failure_ordering() {
    let user = [1; 20];
    let other = [2; 20];
    let mut map = Secondary::from([
        (user, BTreeMap::from([(8, record(8))])),
        (other, BTreeMap::from([(9, record(9))])),
    ]);
    let saved = map.clone();
    assert_eq!(take_secondary(&mut map, &user, 9), None);
    assert_eq!(take_secondary(&mut map, &[3; 20], 9), None);
    assert_eq!(map, saved);
    let mut live = Tracker::default();
    assert_eq!(
        prepare(
            &mut map,
            &mut live,
            user,
            9,
            Route::Spot,
            0,
            [0; 12],
            vec![]
        )
        .unwrap_err(),
        Stop::Missing
    );
    live.insert(user, 9, live_body(20_000));
    assert_eq!(
        prepare(
            &mut map,
            &mut live,
            user,
            9,
            Route::Perpetual,
            2,
            [0; 12],
            vec![]
        )
        .unwrap_err(),
        Stop::MarketOutOfRange { index: 2 }
    );
    assert_eq!(map, saved);
    assert!(!live.contains_user(&user));
}
#[test]
fn all_tags_and_ordered_removal_boundaries() {
    for tag in 0..=255 {
        let mut b = [0xa5; 0x58];
        b[8] = tag;
        assert_eq!(Record::new(b).is_some(), tag != 2);
        if let Some(r) = Record::new(b) {
            assert_eq!(r.bytes(), &b);
        }
    }
    // Exercise both sides of the observed native 32-entry demotion threshold,
    // while making no claim that this logical BTreeMap has the native layout.
    for count in [0, 1, 2, 31, 32, 33, 64, 65] {
        let user = [3; 20];
        let mut map = Secondary::from([(user, (0..count).map(|i| (i, record(i as u8))).collect())]);
        for id in (0..count).rev() {
            assert_eq!(take_secondary(&mut map, &user, id), Some(record(id as u8)));
            if id > 0 {
                assert_eq!(map[&user].len(), id as usize);
            }
        }
        assert_eq!(take_secondary(&mut map, &user, u64::MAX), None);
        assert!(map.is_empty());
    }
}
