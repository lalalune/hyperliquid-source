use node115_nonce_key_decode::sequence::pending::main_agent::read_main_agent;
use std::io::{self, BufRead};
fn main() {
    for row in io::stdin().lock().lines() {
        let row = row.unwrap();
        let input = &row[2..];
        let mode = row.as_bytes()[0] - 48;
        let depth = row.as_bytes()[1] - 48;
        match read_main_agent(input.as_bytes(), mode, depth, &mut Vec::new(), |s, m, d| {
            assert_eq!((m, d), (mode, if mode == 0 { depth - 1 } else { depth }));
            s.starts_with(b" 0").then_some(2)
        }) {
            Some((a, n)) => {
                assert_eq!(&input[n..], "!");
                for x in a.address {
                    print!("{x:02x}")
                }
                match a.valid_until {
                    Some((d, s, f)) => println!(" {d}/{s}/{f}"),
                    None => println!(" -"),
                }
            }
            None => println!("err"),
        }
    }
}
