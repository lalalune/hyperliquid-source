#[path = "../../../../src/node115-evm-rpc-field-identifier-expecting/error_code.rs"]
mod error_code;
use std::io::{self, Read};
fn main() {
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes).unwrap();
    for slot in bytes.chunks_exact(16) {
        println!("{:?}", error_code::decode_code(slot.try_into().unwrap()));
    }
}
