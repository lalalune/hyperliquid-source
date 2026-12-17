use node115_replay_wire_encoder::encode_client_blocks_error;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut parts = line.split_whitespace();
        let tag = parts.next().unwrap().parse().unwrap();
        let pair = parts
            .next()
            .map(|x| [x.parse().unwrap(), parts.next().unwrap().parse().unwrap()]);
        match encode_client_blocks_error(tag, pair) {
            Ok(bytes) => {
                for byte in bytes {
                    print!("{byte:02x}");
                }
                println!();
            }
            Err(e) => println!("{e:?}"),
        }
    }
}
