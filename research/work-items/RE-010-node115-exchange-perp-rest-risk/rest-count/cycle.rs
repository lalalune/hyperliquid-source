        use exchange::perp_rest_risk::TradeLimits;
        let mut sink = NoopOverflowSink;
        let other = [33;20];
        ex.open_orders.counts.insert(other, 71);
        let ready = ex.stage_perp_limit(&request, inputs,
            |_,_| Ok(TradeLimits { first: 2000, second: 2000 }), |_| panic!()).unwrap();
        let PerpInsertion::Ready(entry) = ready else { panic!("{ready:?}") };
        let id = entry.pending.oid;
        ex.insert_reserved_perp_rest(&entry, &mut sink).unwrap();
        assert!(ex.insert_reserved_perp_rest(&entry, &mut sink).is_err());
        assert!(ex.cancel_perp_rest(asset, &other, id, &mut sink, |_| panic!()).is_err());
        let check = |ex: &mut Exchange| {
            assert_eq!(ex.open_orders.counts[&other], 71);
            let reason = match ex.enter_perp_match(&request, inputs).unwrap() {
                PerpInsertion::Ready(_) => 0,
                PerpInsertion::Rejected { error: OrderError::Market { reason, .. }, .. } => reason,
                result => panic!("{result:?}"),
            };
            format!("{} {}", ex.open_orders.counts[&user], reason)
        };
        let open = check(&mut ex);
        ex.cancel_perp_rest(asset, &user, id, &mut sink, |_| panic!()).unwrap();
        assert!(ex.cancel_perp_rest(asset, &user, id, &mut sink, |_| panic!()).is_err());
        println!("{open} {}", check(&mut ex));
    }
}
