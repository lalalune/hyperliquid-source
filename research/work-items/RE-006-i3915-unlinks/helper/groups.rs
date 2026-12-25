#[test]
fn grouped_house_lookup() {
    let mut seen = 0;
    for row in include_str!("group-probes.txt").lines() {
        let mut items = row.split_whitespace();
        let n: usize = items.next().unwrap().parse().unwrap();
        let asset: usize = items.next().unwrap().parse().unwrap();
        let index: isize = items.next().unwrap().parse().unwrap();
        assert_eq!(items.next(), None);
        let mut observer = Observer {
            fail: "-",
            spot: false,
            calls: vec![],
        };
        let mut houses = Vec::with_capacity(3);
        houses.resize_with(n, || House {
            market: Market::default(),
            other: [0; 0x510 - size_of::<Market>()],
        });
        let base = houses.as_ptr();
        let mut ctx = Context {
            before: [0; 96],
            clock: [0; 3],
            pad: [0; 36],
            spot: Market::default(),
            middle: [0; 0x7c0 - 0x90 - size_of::<Market>()],
            houses,
            after: [0; 0xa58 - 0x7d8],
            window: 120.,
            observer: &mut observer,
        };
        let result = panic::catch_unwind(AssertUnwindSafe(|| ctx.house_mut(asset) as *const House));
        if index >= 0 {
            assert!(index < n as isize);
            assert_eq!(result.unwrap(), base.wrapping_add(index as usize));
        } else {
            let failure = result.unwrap_err();
            assert_eq!(
                failure.downcast_ref::<String>().unwrap(),
                "called `Result::unwrap()` on an `Err` value: Invalid perp DEX"
            );
        }
        assert!(observer.calls.is_empty());
        seen += 1;
    }
    assert_eq!(seen, 44);
}
