// Append to a scratch copy of tests/integration.rs for its order_req and user helpers.
#[test]
fn modify_builder_3915() {
    compare_replacement(false);
}

#[test]
fn explicit_reinsertion_3915() {
    compare_replacement(true);
}

fn compare_replacement(control: bool) {
    use std::cell::RefCell;

    #[derive(Default)]
    struct Quotes(RefCell<Vec<(u8, Option<OrderBuilder>)>>);
    impl BookRiskOracle for Quotes {
        fn signed_position(&self, _: &[u8; 20]) -> Szi {
            Szi::ZERO
        }

        fn max_trade_sz(
            &self,
            who: &[u8; 20],
            _: Side,
            _: Px,
            size: Sz,
            terms: Option<&OrderBuilder>,
        ) -> Sz {
            self.0.borrow_mut().push((who[0], terms.cloned()));
            size
        }
    }

    let zero = OrderBuilder {
        recipient: user(7),
        fee: 0,
        shares: vec![],
    };
    let split = OrderBuilder {
        recipient: user(8),
        fee: 13,
        shares: vec![(user(9), 500), (user(10), 750)],
    };
    let mut differences = 0;
    for (case, terms) in [
        ("absent", None),
        ("zero", Some(zero)),
        ("split", Some(split)),
    ] {
        for cross in [false, true] {
            let mut book = Book::new();
            let mut risk = Quotes::default();
            let mut sink = NoopOverflowSink;
            let mut original = order_req(1, user(1), Side::Bid, 90, 4, Tif::Gtc, false);
            original.builder = terms.clone();
            book.insert_order(original, &mut risk, &mut sink).unwrap();
            assert_eq!(book.get_order(1).unwrap().builder, terms);
            if cross {
                let ask = order_req(2, user(2), Side::Ask, 100, 1, Tif::Gtc, false);
                book.insert_order(ask, &mut risk, &mut sink).unwrap();
            }
            let request = ModifyOrderRequest {
                old_oid: 1,
                new_oid: 3,
                user: user(1),
                new_side: Side::Bid,
                new_limit_px: Px(100),
                new_sz: Sz(3),
                new_tif: if cross { Tif::Gtc } else { Tif::Alo },
                new_reduce_only: false,
                timestamp: 30,
                new_cloid: None,
            };
            let old = if control {
                let old = book
                    .cancel_order(&request.user, request.old_oid, &mut sink)
                    .unwrap();
                let mut new = order_req(3, user(1), Side::Bid, 100, 3, request.new_tif, false);
                new.builder = old.builder.clone();
                book.insert_order(new, &mut risk, &mut sink).unwrap();
                old
            } else {
                book.modify_order(request, &mut risk, &mut sink).unwrap().0
            };
            assert_eq!(old.builder, terms);
            assert!(book.get_order(1).is_none());
            let row = book.get_order(3).unwrap();
            assert_eq!(row.sz, Sz(if cross { 2 } else { 3 }));
            let live = row.builder.clone();
            let quotes = risk.0.take();
            if cross {
                assert_eq!(quotes, [(2, None), (1, live.clone())]);
            } else {
                assert!(quotes.is_empty());
            }
            let last = order_req(4, user(3), Side::Ask, 100, 1, Tif::Ioc, false);
            book.insert_order(last, &mut risk, &mut sink).unwrap();
            let later = risk.0.take();
            assert_eq!(later, [(1, live.clone()), (3, None)]);
            assert_eq!(book.get_order(3).unwrap().builder, live);
            let quotes = quotes
                .iter()
                .map(|(u, b)| (*u, b.as_ref().map(|v| v.fee)))
                .collect::<Vec<_>>();
            let later = later
                .iter()
                .map(|(u, b)| (*u, b.as_ref().map(|v| v.fee)))
                .collect::<Vec<_>>();
            println!(
                "{case} cross={cross} old_fee={:?} live_fee={:?} quotes={quotes:?} later={later:?}",
                terms.as_ref().map(|b| b.fee),
                live.as_ref().map(|b| b.fee)
            );
            differences += usize::from(live != terms);
        }
    }
    println!("retention differences {differences}/6");
    assert_eq!(
        differences, 0,
        "ordinary live replacements should retain the old builder"
    );
}
