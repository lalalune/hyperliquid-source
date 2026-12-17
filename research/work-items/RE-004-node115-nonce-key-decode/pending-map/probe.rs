use node115_nonce_key_decode::sequence::pending::read_state;
use std::{
    io::{self, BufRead},
    num::NonZeroI32,
};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (d, input) = line.split_once(' ').unwrap();
        let mut calls = 0;
        match read_state(
            input.as_bytes(),
            0,
            d.parse().unwrap(),
            &mut Vec::new(),
            |_, s, _, _| s.starts_with(b"0").then_some(1),
            |s| {
                calls += 1;
                (s == b"x").then_some((NonZeroI32::MIN, 1, 2))
            },
        ) {
            Err(e) => println!("{calls} {e:?}"),
            Ok((state, n)) => {
                print!("{calls} {n} {:?}", state.nonces[0].values);
                for (key, set) in state.pending {
                    print!(
                        " {}:{}",
                        key.iter().map(|&x| x as u32).sum::<u32>(),
                        set.len()
                    );
                }
                println!();
            }
        }
    }
}
