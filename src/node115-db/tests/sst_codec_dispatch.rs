//! Data blocks from the #115 RocksDB and codec rebuilds. The test file is
//! a prefix, one intact frame, optional space and its complete table footer.
use node115_db::{
    block_reader::{
        OfflineBlockReader,
        block_contents::{ContentsError, TableBlockError},
        data_entries::read_data_entries,
        footer::FooterError,
        stored_block::StoredBlockError,
    },
    rocks_db::BlockHandle,
};
use std::{borrow::Cow, collections::BTreeSet};

const ZLIB: &str = include_str!("../../../research/work-items/RE-009-i3910-zlib43/expected.txt");
const BZIP: &str = include_str!("../../../research/work-items/RE-009-i3910-bzip43/expected.txt");
const LZ4: &str = include_str!("../../../research/work-items/RE-009-i3910-blocks41/expected.txt");
const ZSTD: &str = include_str!("../../../research/work-items/RE-009-i3910-zstd43/expected.txt");

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn backing(frame: &[u8], footer: &[u8]) -> (Vec<u8>, BlockHandle) {
    let mut file = vec![0xd8; 11];
    let handle = BlockHandle {
        offset: file.len() as u64,
        size: (frame.len() - 5) as u64,
    };
    file.extend(frame);
    file.extend([0xbb; 7]);
    file.extend(footer);
    (file, handle)
}

#[test]
fn native_tables_verify_before_decode_or_allocation() {
    let mut seen = BTreeSet::new();
    for line in [ZLIB, BZIP, LZ4, ZSTD].into_iter().flat_map(str::lines) {
        if !line.starts_with("sst ") {
            continue;
        }
        let ["sst", version, tag, raw, footer, plain] =
            line.split_ascii_whitespace().collect::<Vec<_>>()[..]
        else {
            panic!("bad fixture")
        };
        let tag = tag.parse::<u8>().unwrap();
        let version = version.parse::<u32>().unwrap();
        assert!(seen.insert((version, tag)));
        let frame = hex(raw);
        let logical = hex(plain);
        let (file, handle) = backing(&frame, &hex(footer));
        let at = (handle.offset + handle.size) as usize;
        assert_eq!(file[at], tag);
        let reader = OfflineBlockReader::new(&file);
        let unchecked = reader.read_block_contents(handle, logical.len());
        let checked = reader.read_checked_block_contents(handle, logical.len());
        if tag == 2 {
            // Z_SOLO sees two null allocator callbacks, even for valid streams.
            let failed = Err(TableBlockError::Contents(ContentsError::InvalidZlib));
            assert_eq!(unchecked, Err(ContentsError::InvalidZlib));
            assert_eq!(checked, failed);
            assert_eq!(reader.read_checked_block_contents(handle, 0), failed);
        } else {
            let block = unchecked.unwrap();
            assert_eq!(block.compression, tag);
            assert_eq!(block.stored_payload, &frame[..frame.len() - 5]);
            assert_eq!(block.stored_checksum.to_le_bytes(), file[at + 1..at + 5]);
            assert_eq!(block.unverified_contents.as_ref(), logical);
            let decoded = checked.unwrap();
            assert!(matches!(decoded, Cow::Owned(_)));
            assert_eq!(decoded.as_ref(), logical);
            assert_eq!(read_data_entries(&decoded).unwrap().len(), 2);
            let limit = logical.len() - 1;
            assert!(matches!(
                reader.read_checked_block_contents(handle, limit),
                Err(TableBlockError::Contents(ContentsError::OutputLimit {size, limit: actual}))
                  if size > limit && actual == limit
            ));
        }
        // 7 and 64 can share a payload. Changing only the tag still
        // invalidates the checksum, even with no capacity for output.
        for index in [handle.offset as usize, at, at + 1, at + 4] {
            let mut bad = file.clone();
            bad[index] ^= if index == at && matches!(tag, 7 | 64) {
                7 ^ 64
            } else {
                1
            };
            assert!(matches!(
                OfflineBlockReader::new(&bad).read_checked_block_contents(handle, 0),
                Err(TableBlockError::Stored(
                    StoredBlockError::ChecksumMismatch { .. }
                ))
            ));
        }
    }
    let expected = (0..=5)
        .flat_map(|v| [2, 3, 4, 5, 7, 64].map(|t| (v, t)))
        .collect::<BTreeSet<_>>();
    assert_eq!(seen, expected);
}

fn no_checksum(frame: &[u8]) -> (Vec<u8>, BlockHandle) {
    let row = ZSTD.lines().find(|r| r.starts_with("sst 5 7 ")).unwrap();
    let mut footer = hex(row.split_ascii_whitespace().nth(4).unwrap());
    footer[0] = 0;
    backing(frame, &footer)
}

#[test]
fn empty_plain_snappy_and_unknown_methods_keep_the_store_contract() {
    for (tag, payload, expected) in [
        (0, b"".as_slice(), b"".as_slice()),
        (0, b"abc", b"abc"),
        (1, b"\x03\x08abc", b"abc"),
    ] {
        let mut frame = payload.to_vec();
        frame.extend([tag, 0, 0, 0, 0]);
        let (file, h) = no_checksum(&frame);
        let reader = OfflineBlockReader::new(&file);
        let decoded = reader
            .read_checked_block_contents(h, expected.len())
            .unwrap();
        assert_eq!(matches!(decoded, Cow::Borrowed(_)), tag == 0);
        assert_eq!(&*decoded, expected);
    }
    for tag in [6, 8, 63, 65, 255] {
        let (file, h) = no_checksum(&[tag, 0, 0, 0, 0]);
        assert_eq!(
            OfflineBlockReader::new(&file).read_checked_block_contents(h, 0),
            Err(TableBlockError::Contents(
                ContentsError::UnsupportedCompression(tag)
            ))
        );
    }
}

#[test]
fn codec_specific_boundaries() {
    for tag in [2, 3, 4, 5, 7, 64] {
        let frame = [0x80, tag, 0, 0, 0, 0];
        let (file, h) = no_checksum(&frame);
        let reader = OfflineBlockReader::new(&frame);
        let short = BlockHandle { offset: 0, ..h };
        assert_eq!(
            reader.read_block_contents(short, 0),
            Err(ContentsError::UnsupportedCompression(tag))
        );
        assert_eq!(
            reader.read_checked_block_contents(short, 0),
            Err(TableBlockError::Footer(FooterError::TooShort))
        );
        let error = match tag {
            2 => ContentsError::InvalidZlib,
            3 => ContentsError::InvalidBzip2,
            4 | 5 => ContentsError::InvalidLz4,
            _ => ContentsError::InvalidZstd,
        };
        assert_eq!(
            OfflineBlockReader::new(&file).read_checked_block_contents(h, 1),
            Err(TableBlockError::Contents(error))
        );
    }
}

#[test]
fn expanded_lengths_are_checked_independently_of_the_hint() {
    for tag in [7, 64] {
        // The reference case "at-guard" reserves up to one MiB for three bytes.
        let mut frame = hex("80804028B52FFD2003190000616263");
        frame.extend([tag, 0, 0, 0, 0]);
        let (file, h) = no_checksum(&frame);
        let reader = OfflineBlockReader::new(&file);
        assert_eq!(
            &*reader.read_checked_block_contents(h, 1 << 20).unwrap(),
            b"abc"
        );
        assert_eq!(
            reader.read_checked_block_contents(h, 3),
            Err(TableBlockError::Contents(ContentsError::OutputLimit {
                size: 1 << 20,
                limit: 3
            }))
        );
    }
    let row = BZIP.lines().find(|r| r.starts_with("sst 5 3 ")).unwrap();
    let frame = hex(row.split_ascii_whitespace().nth(3).unwrap());
    let expected = hex(row.split_ascii_whitespace().nth(5).unwrap());
    let mut small = vec![5];
    assert!(frame[0] >= 128 && frame[1] < 128);
    small.extend(&frame[2..frame.len() - 5]);
    small.extend([3, 0, 0, 0, 0]);
    let (file, h) = no_checksum(&small);
    let reader = OfflineBlockReader::new(&file);
    assert_eq!(
        reader
            .read_checked_block_contents(h, expected.len())
            .unwrap()
            .as_ref(),
        expected
    );
    assert!(matches!(
        reader.read_checked_block_contents(h, 5),
        Err(TableBlockError::Contents(ContentsError::OutputLimit {
            limit: 5,
            ..
        }))
    ));
    small[0] = 4;
    let (file, h) = no_checksum(&small);
    assert_eq!(
        OfflineBlockReader::new(&file).read_checked_block_contents(h, expected.len()),
        Err(TableBlockError::Contents(ContentsError::InvalidBzip2))
    );
}
