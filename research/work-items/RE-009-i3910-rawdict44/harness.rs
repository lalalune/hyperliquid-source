// MIT. Both the original dictionary-free protocol and the new dictionary requests.
#![forbid(unsafe_code)]
use std::io::{self, Read, Write};

#[derive(Debug, PartialEq, Eq)]
enum ContentsError {
    InvalidZstd,
    UnsupportedZstdDictionary,
    OutputLimit { size: usize, limit: usize },
    Allocation,
}

mod zstd;

fn main() {
    let supplied = std::env::args().nth(1).as_deref() == Some("--dictionary");
    let mut src = io::stdin().lock();
    let mut dst = io::stdout().lock();
    let mut header = [0; 12];
    while src
        .read_exact(&mut header[..if supplied { 12 } else { 8 }])
        .is_ok()
    {
        let limit = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
        let mut data = vec![0; u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize];
        let mut dict = vec![0; u32::from_le_bytes(header[8..].try_into().unwrap()) as usize];
        src.read_exact(&mut data).unwrap();
        src.read_exact(&mut dict).unwrap();
        let result = if supplied {
            zstd::decode_with_dictionary(&data, limit, &dict)
        } else {
            zstd::decode(&data, limit)
        };
        let (status, value): (u32, Vec<u8>) = match result {
            Ok(bytes) => {
                assert!(bytes.len() <= limit);
                (0, bytes)
            }
            Err(ContentsError::InvalidZstd) => (1, vec![]),
            Err(ContentsError::OutputLimit { size, limit: given }) => {
                assert!(given == limit && size > limit);
                (2, (size as u64).to_le_bytes().to_vec())
            }
            Err(ContentsError::UnsupportedZstdDictionary) => (3, vec![]),
            Err(other) => panic!("{other:?}"),
        };
        dst.write_all(&status.to_le_bytes()).unwrap();
        dst.write_all(&(value.len() as u32).to_le_bytes()).unwrap();
        dst.write_all(&value).unwrap();
        dst.flush().unwrap();
    }
}
