use node115_staking_projection::profiles::vote::store::quorum::*;
use std::io::{self, Read};
fn main() {
    let mut input = io::stdin().lock();
    let mut buf = [0; 73];
    while input.read_exact(&mut buf).is_ok() {
        let mut words = buf[..72]
            .chunks_exact(8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()));
        let records = std::array::from_fn(|_| std::array::from_fn(|_| words.next().unwrap()));
        let result = pair_quorum(&records, words.next().unwrap(), |e, s| {
            match s {
                Selected::Ring([(a, n), (b, m)]) => print!("R{a}/{n}/{b}/{m}"),
                Selected::Tree {
                    root,
                    height,
                    count,
                } => print!("T{root}/{height}/{count}"),
            }
            print!(" Q{e} D");
            buf[72] != 0
        });
        println!(
            " {}",
            match result {
                Ok(false) => "0",
                Ok(true) => "C 1",
                Err(Failure::NonemptySecond) => "trap",
                _ => panic!(),
            }
        );
    }
}
