use node115_alt_trading_action_serialize::types::{Cloid, Order, OrderTypeWire, Tif};
use std::io::{self, BufRead};
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let order = Order {
            asset: 7,
            is_buy: true,
            limit_px: fields.next().unwrap(),
            sz: fields.next().unwrap(),
            reduce_only: false,
            order_type: OrderTypeWire::Limit { tif: Tif::Gtc },
            cloid: (fields.next() == Some(1))
                .then_some(Cloid(std::array::from_fn(|i| (17 * i) as u8))),
        };
        match std::panic::catch_unwind(|| serde_json::to_string_pretty(&order).unwrap()) {
            Ok(s) => println!("{}", s.replace('\n', "")),
            Err(e) => {
                assert_eq!(e.downcast_ref::<&str>(), Some(&"decimal overflow"));
                println!("overflow");
            }
        }
    }
}
