
#[test]
fn builder_row_collision() {
    let mut order = order_record(((1, ([1; 20], 0)), ((1, 1), (1, 1)), (None, (None, (None, vec![])))));
    let absent = order_row(&order);
    order.builder = Some(node115_orderbook::slab::OrderBuilder {
        recipient: [0xab; 20],
        fee: u64::MAX,
        shares: vec![([2; 20], 0), ([3; 20], u64::MAX), ([2; 20], 7)],
    });
    let present = order_row(&order);
    println!("equal rows = {}, restored = {:?}", absent == present, order_record(present.clone()).builder);
    assert_eq!(order_record(present).builder, order.builder);
}
