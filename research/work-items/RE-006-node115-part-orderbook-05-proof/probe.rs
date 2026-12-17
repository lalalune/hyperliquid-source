use node115_order_group_admission::conversion::consumer::{SpotChecked, SpotPriceRoute::*};
use std::io::{self, BufRead};

fn main() {
    assert_eq!(SpotChecked::End.price_route(|_| panic!()), Ok(None));
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let fields: Vec<u64> = line
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [tag, selector, side, price, lots, reference]: [u64; 6] = fields.try_into().unwrap();
        let mut row = [0; 56];
        row[9] = tag as u8;
        row[0] = selector as u8;
        row[53] = side as u8;
        let order = SpotChecked::Continue {
            row,
            market: 17,
            price,
            lots,
            identity: [9; 20],
            slot: [0xcc; 112],
            destination: [0xa5; 112],
            variant: row[..9].try_into().unwrap(),
        };
        let mut called = false;
        let route = order.price_route(|market| {
            assert_eq!(market, 17);
            called = true;
            (reference, [1, 2, 3, 4, 5, 6, 7, 8])
        });
        assert!(called);
        match route {
            Ok(Some(Reject(image))) => {
                for byte in image {
                    print!("{byte:02x}");
                }
                println!();
            }
            Ok(Some(Trigger {
                reference,
                inverted_side,
            })) => println!("trigger {reference} {inverted_side}"),
            Ok(Some(Classify {
                reference,
                inverted_side,
            })) => println!("classify {reference} {inverted_side}"),
            other => panic!("{other:?}"),
        }
    }
}
