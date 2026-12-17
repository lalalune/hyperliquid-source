use node115_bole_user_reply::{E14, Inputs, Outcome, evaluate_ring, reply_bytes};
use std::collections::VecDeque;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let capacity = fields.next().unwrap() as usize;
        let head = fields.next().unwrap() as usize;
        let len = fields.next().unwrap() as usize;
        let token = fields.next().unwrap();
        let gas_limit = fields.next().unwrap();
        let mut entries = VecDeque::with_capacity(capacity);
        for _ in 0..capacity {
            entries.push_back((
                fields.next().unwrap(),
                std::array::from_fn(|_| fields.next().unwrap()),
            ));
        }
        assert!(fields.next().is_none());
        assert_eq!(capacity, entries.capacity());
        for _ in 0..head {
            let row = entries.pop_front().unwrap();
            entries.push_back(row);
        }
        entries.truncate(len);
        assert_eq!(
            entries.as_slices().1.len(),
            (head + len).saturating_sub(capacity)
        );
        let input = Inputs {
            input_len: 64,
            gas_limit,
            reply_len: 128,
            parse_ok: true,
            token,
            count: u64::MAX,
            token_found: true,
            entry_found: false,
            v0: 0,
            v8: 0,
            v10: 0,
            v18: 0,
            f58: E14 + 1,
            f78: E14 - 1,
        };
        match evaluate_ring(&input, &entries) {
            Outcome::Reply { total_gas, words } => {
                print!("reply {total_gas} ");
                for byte in reply_bytes(words) {
                    print!("{byte:02x}");
                }
                println!();
            }
            Outcome::Code(c) => println!("code {c:#x}"),
            Outcome::OutOfGas => println!("out of gas"),
            Outcome::InvalidInput => panic!("unexpected parse failure"),
        }
    }
}
