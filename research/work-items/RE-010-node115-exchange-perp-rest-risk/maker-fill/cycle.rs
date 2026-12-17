{
    use exchange::assets::{NoopOverflowSink, Sz};
    use exchange::orderbook::{FillEvent,UnboundedRiskOracle};
    let mut sink = NoopOverflowSink;
    ex.open_orders.counts.insert(user,7);
    ex.insert_reserved_perp_rest(&entry, &mut sink).unwrap();
    let fill = FillEvent { maker:user, taker:[99;20], maker_oid:123, taker_oid:124,
        taker_side:order.side.opposite(), px:entry.price, sz:Sz(filled as u64) };
    #[cfg(before)]
    {
        let mut taker = entry.pending.as_book_request();
        taker.user = fill.taker;
        taker.side = fill.taker_side;
        taker.oid = fill.taker_oid;
        taker.sz = fill.sz;
        let out=ex.perp_books.insert_order(asset,taker,&mut UnboundedRiskOracle::default(),&mut sink).unwrap();
        assert_eq!(out.fills,[fill]);
    }
    #[cfg(after)]
    {
        for bad in [FillEvent{maker:[33;20],..fill},FillEvent{px:Px(1),..fill},
            FillEvent{taker:user,..fill},FillEvent{sz:Sz(26),..fill}] {
            assert!(ex.apply_perp_fill(asset,bad,&mut sink, |_|panic!()).is_err());
        }
        ex.apply_perp_fill(asset,fill,&mut sink, |e|logs.push(e)).unwrap();
        if filled==quantity {
            assert!(ex.apply_perp_fill(asset,fill,&mut sink, |_|panic!()).is_err());
        }
    }
    let book=ex.perp_books.get(&asset).unwrap();
    assert_eq!(book.get_order(123).is_none(),filled==quantity);
    print!("{} {} {} ",book.get_order(123).map_or(0,|o|o.sz.0),ex.open_orders.counts[&user],book.total_sz().0);
}
