{
    use exchange::assets::{NoopOverflowSink, Sz};
    use exchange::orderbook::UnboundedRiskOracle;
    let mut sink = NoopOverflowSink;
    let mut risk = UnboundedRiskOracle::default();
    let maker = entry.pending.as_book_request();
    ex.perp_books.insert_order(asset, maker.clone(), &mut risk, &mut sink).unwrap();
    if filled > 0 {
        let mut taker = maker;
        taker.user = [99; 20];
        taker.side = order.side.opposite();
        taker.oid = 124;
        taker.sz = Sz(filled as u64);
        let outcome = ex.perp_books.insert_order(asset, taker, &mut risk, &mut sink).unwrap();
        assert_eq!(outcome.fills[0].sz, Sz(filled as u64));
    }
    let live = Sz((quantity - filled) as u64);
    assert_eq!(ex.perp_books.get(&asset).unwrap().total_sz(), live);
    #[cfg(before)]
    ex.perp_books.cancel_order(&asset, &user, 123, &mut sink).unwrap();
    #[cfg(after)]
    {
        use exchange::orderbook::CancelError;
        use exchange::perp_rest_risk::RestCancelError;
        for (who, oid, err) in [([99; 20], 123, CancelError::WrongOwner), (user, 125, CancelError::NotFound)] {
            assert_eq!(ex.cancel_perp_rest(asset, &who, oid, &mut sink, |_| panic!()), Err(RestCancelError::Book(err)));
            assert_eq!(ex.perp_books.get(&asset).unwrap().total_sz(), live);
        }
        let removed = ex.cancel_perp_rest(asset, &user, 123, &mut sink, |e| logs.push(e)).unwrap();
        assert_eq!((removed.sz, removed.orig_sz), (live, Sz(requested as u64)));
        assert_eq!(ex.cancel_perp_rest(asset, &user, 123, &mut sink, |_| panic!()), Err(RestCancelError::Book(CancelError::NotFound)));
    }
    assert!(ex.perp_books.get(&asset).unwrap().get_order(123).is_none());
    print!("{} ", ex.perp_books.get(&asset).unwrap().total_sz().0);
}
