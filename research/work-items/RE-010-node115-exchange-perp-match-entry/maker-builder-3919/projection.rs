#[test]
fn builder_projection() {
    use exchange::{
        action_wire::user::orders::Builder, perp_order_ids::PerpInsertion,
        perp_pretrade::PerpPretrade, placement::PlacementRequest, trading::PreparedOrder,
    };
    let project = |fee: Option<u64>, lots| {
        let (mut ex, context) = state();
        let house = &mut ex
            .dex_registry
            .get_mut(exchange::dex_registry::registry::Pdi(0))
            .unwrap()
            .clearinghouse;
        house
            .order_caps
            .reference_prices
            .insert(PerpAsset(0), 10000);
        house.order_caps.reset_interval_ms = std::num::NonZeroU64::new(1000);
        let builder = fee.map(|fee| Builder {
            builder: [0x31; 20],
            fee,
            shares: vec![],
        });
        let order = PreparedOrder {
            asset: PerpAsset(0),
            lots,
            price: 10000,
            side: Side::Bid,
            reduce_only: false,
            order_type: PreparedType::Limit(2),
            client_id: None,
        };
        let request = PlacementRequest {
            index: 0,
            user: context.user,
            order: &order,
            builder: builder.as_ref(),
            bid: 0,
        };
        let inputs = PerpPretrade {
            context: &context,
            priority_alo: false,
            risk_flag: false,
        };
        let PerpInsertion::Ready(entry) = ex.enter_perp_match(&request, inputs).unwrap() else {
            panic!("expected a resting candidate")
        };
        (entry, entry.pending.as_book_request())
    };
    let baseline = project(None, 1000);
    for (fee, lots) in [(Some(0), 1000), (Some(13), 1000), (None, 1001)] {
        let (entry, request) = project(fee, lots);
        if lots != 1000 {
            assert_ne!(entry, baseline.0);
            assert_ne!(request, baseline.1);
        }
        println!(
            "fee={fee:?} lots={lots} entry_equal={} request_equal={}",
            entry == baseline.0,
            request == baseline.1
        );
    }
}
