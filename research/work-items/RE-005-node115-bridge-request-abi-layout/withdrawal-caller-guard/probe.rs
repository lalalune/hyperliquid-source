use node115_bridge_request_abi::encode_withdrawal_from_caller;
use std::io::{self, Read, Write};

fn main() {
    let mut fixtures = Vec::new();
    io::stdin().read_to_end(&mut fixtures).unwrap();
    assert_eq!(fixtures.len() % 128, 0);
    let mut out = io::stdout().lock();
    for input in fixtures.chunks_exact(128) {
        match encode_withdrawal_from_caller(input.try_into().unwrap()) {
            Ok(bytes) => out.write_all(&bytes).unwrap(),
            Err(e) => {
                out.write_all(&e.tag.to_le_bytes()).unwrap();
                out.write_all(&e.scalar0.to_le_bytes()).unwrap();
            }
        }
    }
}
