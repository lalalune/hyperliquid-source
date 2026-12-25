// MIT. One request at a time, no native bindings in this process.
#![forbid(unsafe_code)]
use std::io::{self, Read, Write};
#[derive(Debug, PartialEq, Eq)]
enum ContentsError {
    InvalidZstd,
    OutputLimit { size: usize, limit: usize },
    Allocation,
}
mod zstd;

fn main() {
    let mut input = io::stdin().lock();
    let mut response = io::stdout().lock();
    let mut header = [0; 8];
    while input.read_exact(&mut header).is_ok() {
        let limit = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
        let mut data = vec![0; u32::from_le_bytes(header[4..].try_into().unwrap()) as usize];
        input.read_exact(&mut data).unwrap();
        let (status, value): (u32, Vec<u8>) = match zstd::decode(&data, limit) {
            Ok(raw) => {
                assert!(raw.len() <= limit);
                (0, raw)
            }
            Err(ContentsError::InvalidZstd) => (1, vec![]),
            Err(ContentsError::OutputLimit {
                size,
                limit: supplied,
            }) => {
                assert!(size > supplied && limit == supplied);
                (2, (size as u64).to_le_bytes().to_vec())
            }
            Err(e) => panic!("{e:?}"),
        };
        response.write_all(&status.to_le_bytes()).unwrap();
        response
            .write_all(&(value.len() as u32).to_le_bytes())
            .unwrap();
        response.write_all(&value).unwrap();
        response.flush().unwrap();
    }
}
