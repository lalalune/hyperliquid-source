// Packet-only driver for the existing public reader.
use node115_db::block_handle_codec::BlockHandle;
use node115_db::block_reader::{OfflineBlockReader, stored_block::StoredBlockError};
use std::io::{self, BufRead};

fn main() {
    let mut count = 0;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let len: usize = fields.next().unwrap().parse().unwrap();
        let tag: u8 = fields.next().unwrap().parse().unwrap();
        let word = u32::from_str_radix(fields.next().unwrap(), 16).unwrap();
        let wrong = u32::from_str_radix(fields.next().unwrap(), 16).unwrap();
        assert_ne!(wrong, word);
        assert!(fields.next().is_none());
        let payload: Vec<u8> = (0..len).map(|i| (7 * i + len + 1) as u8).collect();
        let handle = BlockHandle {
            offset: 3,
            size: len as u64,
        };
        let mut backing = vec![0x5a; 3];
        backing.extend_from_slice(&payload);
        backing.push(tag);
        let pos = backing.len();
        backing.extend(word.to_le_bytes());
        let block = OfflineBlockReader::new(&backing)
            .read_stored_block(handle, 4)
            .unwrap();
        assert_eq!(block.payload, payload);
        assert_eq!(block.compression, tag);
        assert_eq!(
            OfflineBlockReader::new(&backing[..pos + 3]).read_stored_block(handle, 4),
            Err(StoredBlockError::MissingTrailer)
        );
        let mismatch =
            |stored, computed| Err(StoredBlockError::ChecksumMismatch { stored, computed });
        backing[pos - 1] ^= 1;
        assert_eq!(
            OfflineBlockReader::new(&backing).read_stored_block(handle, 4),
            mismatch(
                word,
                word ^ u32::from(tag).wrapping_mul(0x6b9083d9)
                    ^ u32::from(tag ^ 1).wrapping_mul(0x6b9083d9)
            )
        );
        backing[pos - 1] = tag;
        for bad in [word ^ 1, wrong] {
            backing[pos..].copy_from_slice(&bad.to_le_bytes());
            assert_eq!(
                OfflineBlockReader::new(&backing).read_stored_block(handle, 4),
                mismatch(bad, word)
            );
        }
        count += 1;
    }
    assert!(count > 0);
    println!(
        "Rust accepted {count} rejected {} (truncated, tag flip, word flip, helper length L+1)",
        count * 4
    );
}
