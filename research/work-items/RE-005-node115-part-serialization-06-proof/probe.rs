#[path = "../../../src/node115-octet-record-encoder/src/sequence_prefix.rs"]
mod sequence_prefix;
use node115_octet_record_encoder::{count, write};
use std::io::{self, Read};

fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    assert_eq!(input.len() % 376, 0);
    for element in input.chunks_exact(376) {
        let Some((tag, record)) = sequence_prefix::sequence_prefix(element.try_into().unwrap())
        else {
            println!("-");
            continue;
        };
        let mut bytes = vec![tag];
        let mut size = 1;
        count(&record, &mut size).unwrap();
        write(&record, &mut bytes).unwrap();
        assert_eq!(size as usize, bytes.len());
        for byte in bytes {
            print!("{byte:02x}");
        }
        println!();
    }
}
