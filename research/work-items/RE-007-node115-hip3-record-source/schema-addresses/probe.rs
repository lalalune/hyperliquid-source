use node115_hip3_disabled_record::{Mode, encode_schema_addresses};
use std::io::{self, Read};

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    assert_eq!(data.len() % 0xae, 0);
    for row in data.chunks_exact(0xae) {
        for mode in [Mode::Array, Mode::Map] {
            for byte in encode_schema_addresses(row, mode).unwrap().as_bytes() {
                print!("{byte:02x}");
            }
            println!();
        }
    }
}
