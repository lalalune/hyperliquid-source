use node115_nonce_key_decode::sequence::pending::read_tracker;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let input = line.unwrap();
        match read_tracker(input.as_bytes(), 0, 6, &mut Vec::new(), |_, s, _, _| {
            s.starts_with(b"0").then_some(1)
        }) {
            Err(e) => println!("{e:?}"),
            Ok((state, n)) => {
                assert_eq!(&input[n..], "!");
                assert_eq!(state.nonces[0].values, [7, 9]);
                assert_eq!(state.pending.len(), 1);
                for (_, (date, seconds, fraction)) in &state.pending[0].1 {
                    print!("{date}/{seconds}/{fraction} ");
                }
                println!();
            }
        }
    }
}
