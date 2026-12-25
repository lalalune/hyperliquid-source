use node115_modify_window_admission::{
    amount::{self, Row},
    row_balance::{source, Deduction},
};
use std::io::stdin;

fn main() {
    for line in stdin().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace();
        let text = words.next().unwrap();
        let key = std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap());
        let value = words.next().unwrap().parse().unwrap();
        let cost = words.next().unwrap().parse().unwrap();
        let reserve = words.next().unwrap().parse::<u64>().ok();
        let option = words.next().unwrap().parse().unwrap();
        let trace = std::cell::RefCell::new(String::new());
        let result = source(
            &key,
            option,
            |k, m, o| {
                assert_eq!((k, m, o), (&key, 4, option));
                trace.borrow_mut().push('S');
                (value, cost)
            },
            |k| {
                assert_eq!(k, &key);
                trace.borrow_mut().push('R');
                reserve
            },
            |d| {
                trace
                    .borrow_mut()
                    .push(if d == Deduction::Summary { 'A' } else { 'B' })
            },
        );
        match result {
            Ok(signed) => {
                let amount = amount::available(
                    7,
                    Some(3),
                    None,
                    |_| {
                        Some(Row {
                            token: 7,
                            marker: 0,
                            ceiling: 0,
                            used: 0,
                            mode: option,
                        })
                    },
                    |i, m, o| {
                        assert_eq!((i, m, o), (3, 4, option));
                        signed
                    },
                    |_| unreachable!(),
                    |_| unreachable!(),
                )
                .unwrap();
                println!("{signed} {amount} {}", trace.into_inner());
            }
            Err(d) => println!("{d:?} {}", trace.into_inner()),
        }
    }
}
