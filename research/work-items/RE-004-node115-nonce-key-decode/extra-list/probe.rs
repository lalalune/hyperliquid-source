use node115_nonce_key_decode::sequence::pending::main_agent::read_extra_list;
use std::io::{self, BufRead};
fn main() {
    for row in io::stdin().lock().lines() {
        let row = row.unwrap();
        let input = &row[2..];
        let mode = row.as_bytes()[0] - 48;
        let depth = row.as_bytes()[1] - 48;
        match read_extra_list(input.as_bytes(), mode, depth, &mut Vec::new(), |s, m, d| {
            assert_eq!((m, d), (mode, if mode == 0 { depth - 2 } else { depth }));
            s.starts_with(b" 0").then_some(2)
        }) {
            Some((items, n)) => {
                assert_eq!(&input[n..], "!");
                for item in items {
                    for x in item.name.as_bytes() {
                        print!("{x:02x}")
                    }
                    print!(":");
                    for x in item.agent.address {
                        print!("{x:02x}")
                    }
                    if let Some((d, s, f)) = item.agent.valid_until {
                        print!("/{d}/{s}/{f}")
                    }
                    print!(" ");
                }
                println!();
            }
            None => println!("err"),
        }
    }
}
