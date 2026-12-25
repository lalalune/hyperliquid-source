use node115_db::{
    block_reader::{
        OfflineBlockReader, block_contents::ContentsError, data_entries::read_data_entries,
        footer::TableFooter, stored_block::StoredBlockError,
    },
    rocks_db::BlockHandle,
};

const NATIVE: &str =
    include_str!("../../../research/work-items/RE-009-i3910-blocks41/expected.txt");

fn hex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}

fn footer(version: &str) -> Vec<u8> {
    let mut fields = NATIVE
        .lines()
        .find(|s| s.starts_with(&format!("sst {version} 4 ")))
        .unwrap()
        .split_ascii_whitespace();
    hex(fields.nth(4).unwrap())
}

fn decode(version: &str, data: &[u8], tag: u8, limit: usize) -> Result<Vec<u8>, ContentsError> {
    let mut frame = data.to_vec();
    frame.extend([tag, 0, 0, 0, 0]);
    frame.extend(footer(version));
    let handle = BlockHandle {
        offset: 0,
        size: data.len() as u64,
    };
    Ok(OfflineBlockReader::new(&frame)
        .read_block_contents(handle, limit)?
        .unverified_contents
        .into_owned())
}

#[test]
fn stored_frames_expand_like_native_plain_tables() {
    let mut cases = std::collections::BTreeSet::new();
    for line in NATIVE.lines().filter(|s| s.starts_with("sst ")) {
        let [_, version, tag, frame, tail, decoded]: [&str; 6] = line
            .split_ascii_whitespace()
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let version = version.parse::<u32>().unwrap();
        let tag = tag.parse::<u8>().unwrap();
        assert!(version <= 5 && matches!(tag, 4 | 5) && cases.insert((version, tag)));
        let (frame, expected) = (hex(frame), hex(decoded));
        // Only the block and footer are needed, with an arbitrary nonzero offset.
        let mut file = vec![0xaa; 11];
        file.extend_from_slice(&frame);
        file.extend(hex(tail));
        let footer = TableFooter::read_block_based(&file).unwrap();
        assert_eq!(footer.format_version, version);
        let handle = BlockHandle {
            offset: 11,
            size: (frame.len() - 5) as u64,
        };
        let reader = OfflineBlockReader::new(&file);
        let stored = reader
            .read_stored_block(handle, footer.checksum_type)
            .unwrap();
        let result = reader.read_block_contents(handle, expected.len()).unwrap();
        assert_eq!(result.stored_payload, stored.payload);
        assert_eq!(result.compression, tag);
        assert_eq!(
            result.stored_checksum.to_le_bytes(),
            *frame.last_chunk::<4>().unwrap()
        );
        assert_eq!(result.unverified_contents.as_ref(), expected);
        let entries = read_data_entries(&result.unverified_contents).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].0.starts_with(b"acct") && entries[1].0.starts_with(b"acct-z"));
        assert_eq!(entries[1].1, &entries[0].1[3..]);
        let limit = expected.len() - 1;
        assert_eq!(
            reader.read_block_contents(handle, limit),
            Err(ContentsError::OutputLimit {
                size: expected.len(),
                limit
            })
        );
        // A bad trailer changes integrity, not the compressed payload.
        file[11 + frame.len() - 1] ^= 0x01;
        let reader = OfflineBlockReader::new(&file);
        assert!(matches!(
            reader.read_stored_block(handle, footer.checksum_type),
            Err(StoredBlockError::ChecksumMismatch { .. })
        ));
        assert_eq!(
            reader
                .read_block_contents(handle, expected.len())
                .unwrap()
                .unverified_contents
                .as_ref(),
            expected
        );
    }
    assert_eq!(cases.len(), 12);
}

#[test]
fn release_length_and_corruption_match_native_decoder() {
    let mut cases = 0;
    for line in NATIVE.lines().filter(|s| s.starts_with("edge ")) {
        let [_, case, version, input, expected]: [&str; 5] = line
            .split_ascii_whitespace()
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let expected = match expected {
            "reject" => Err(ContentsError::InvalidLz4),
            ok => Ok(hex(ok.strip_prefix("ok:").unwrap())),
        };
        for tag in [4, 5] {
            assert_eq!(
                decode(version, &hex(input), tag, 16),
                expected,
                "{case} tag {tag}"
            );
        }
        cases += 1;
    }
    assert_eq!(cases, 15);
}

#[test]
fn lz4_needs_a_version_and_respects_the_allocation_bound() {
    let handle = BlockHandle { offset: 0, size: 2 };
    for tag in [4, 5] {
        let frame = [0, 0, tag, 0, 0, 0, 0];
        assert_eq!(
            OfflineBlockReader::new(&frame).read_block_contents(handle, 0),
            Err(ContentsError::UnsupportedCompression(tag))
        );
        assert_eq!(
            decode("5", &[0xff, 0xff, 0xff, 0xff, 7], tag, 1024),
            Err(ContentsError::OutputLimit {
                size: i32::MAX as usize,
                limit: 1024
            })
        );
        assert_eq!(
            decode("1", &[0, 0, 0, 0x80, 0, 0, 0, 0, 0], tag, usize::MAX),
            Err(ContentsError::InvalidLz4)
        );
        assert_eq!(
            decode("2", &[8, 0x30, b'a', b'b', b'c'], tag, 3),
            Err(ContentsError::OutputLimit { size: 8, limit: 3 })
        );
        // A zero match distance is forbidden by the block format.
        assert_eq!(
            decode("5", &[13, 0x13, b'a', 0, 0, 0x50, 1, 2, 3, 4, 5], tag, 13),
            Err(ContentsError::InvalidLz4)
        );
    }
}
