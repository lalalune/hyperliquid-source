// MIT. Standalone transport for the exact production module and varint codec.
#![forbid(unsafe_code)]
use std::io::{self, Read, Write};
#[derive(Debug, PartialEq, Eq)]
enum ContentsError {
    InvalidBzip2,
    OutputLimit { size: usize, limit: usize },
    Allocation,
}

#[path = "../../../src/node115-db/src/block_reader/block_contents/bzip2.rs"]
mod bzip2;

fn main() {
    // One framed request at a time. Payloads and answers are arbitrary bytes.
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut header = [0; 12];
    while input.read_exact(&mut header).is_ok() {
        let mut fields = header
            .chunks_exact(4)
            .map(|x| u32::from_le_bytes(x.try_into().unwrap()));
        let version = fields.next().unwrap();
        let limit = fields.next().unwrap() as usize;
        let mut data = vec![0; fields.next().unwrap() as usize];
        input.read_exact(&mut data).unwrap();
        match bzip2::decode(&data, version, limit) {
            Ok(raw) => {
                output.write_all(&[0]).unwrap();
                output.write_all(&(raw.len() as u32).to_le_bytes()).unwrap();
                output.write_all(&raw).unwrap();
            }
            Err(ContentsError::InvalidBzip2) => output.write_all(&[1]).unwrap(),
            Err(ContentsError::OutputLimit {
                size,
                limit: returned,
            }) => {
                assert!(size > limit);
                assert_eq!(returned, limit);
                output.write_all(&[2]).unwrap();
                output.write_all(&(size as u64).to_le_bytes()).unwrap();
            }
            Err(ContentsError::Allocation) => panic!("unexpected failure in bounded harness"),
        }
        output.flush().unwrap();
    }
}
