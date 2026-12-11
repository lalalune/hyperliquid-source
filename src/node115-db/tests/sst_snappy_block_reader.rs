use node115_db::block_reader::{OfflineBlockReader, block_contents::ContentsError};
use node115_db::rocks_db::BlockHandle;
use std::borrow::Cow;
fn hex(field: &str) -> Vec<u8> {
    let (_, text) = field.split_once('=').unwrap();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
#[test]
fn reference_files_expand_to_the_reference_uncompressed_block() {
    for row in
        include_str!("../../../research/work-items/RE-009-sst-snappy-block-reader-115/expected.txt")
            .lines()
    {
        let (stored, plain) = row.split_once(' ').unwrap();
        let plain = hex(plain);
        for (file, borrowed) in [(hex(stored), false), (plain.clone(), true)] {
            let mut backing = vec![0xff; 19];
            backing.extend_from_slice(&file);
            let handle = BlockHandle {
                offset: 19,
                size: (file.len() - 5) as u64,
            };
            let reader = OfflineBlockReader::new(&backing);
            let size = plain.len() - 5;
            let result = reader.read_block_contents(handle, size).unwrap();
            assert_eq!(&*result.unverified_contents, &plain[..size]);
            assert_eq!(
                matches!(result.unverified_contents, Cow::Borrowed(_)),
                borrowed
            );
            assert_eq!(result.stored_payload, &file[..file.len() - 5]);
            assert_eq!(result.compression, file[file.len() - 5]);
            assert_eq!(
                result.stored_checksum,
                u32::from_le_bytes(file[file.len() - 4..].try_into().unwrap())
            );
            assert_eq!(
                reader.read_block_contents(handle, size - 1),
                Err(ContentsError::OutputLimit {
                    size,
                    limit: size - 1
                })
            );
        }
    }
}
#[test]
fn rejects_missing_trailer_unknown_codec_and_invalid_raw_snappy() {
    let handle = BlockHandle { offset: 0, size: 1 };
    for (bytes, expected) in [
        (&[9, 1, 0, 0, 0][..], ContentsError::MissingTrailer),
        (
            &[9, 4, 0, 0, 0, 0],
            ContentsError::UnsupportedCompression(4),
        ),
        (&[9, 1, 0, 0, 0, 0], ContentsError::InvalidSnappy),
    ] {
        assert_eq!(
            OfflineBlockReader::new(bytes).read_block_contents(handle, 64),
            Err(expected)
        );
    }
}

fn crc_trailer(payload: &[u8], compression: u8) -> u32 {
    let mut crc = u32::MAX;
    for byte in payload.iter().copied().chain([compression]) {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { 0x82f6_3b78 } else { 0 };
        }
    }
    (!crc).rotate_right(15).wrapping_add(0xa282_ead8)
}

#[test]
fn flagging_crc_mismatch_does_not_depend_on_decode_failure() {
    for (payload, compression, data_offset) in [
        (&b"abc"[..], 0, 0),
        (&b"\x03\x08abc"[..], 1, 2), // Raw Snappy length 3 and one literal.
    ] {
        let checksum = crc_trailer(payload, compression);
        let mut file = payload.to_vec();
        file.push(compression);
        file.extend_from_slice(&checksum.to_le_bytes());
        let handle = BlockHandle {
            offset: 0,
            size: payload.len() as u64,
        };
        let original = OfflineBlockReader::new(&file)
            .read_block_contents(handle, 3)
            .unwrap();
        assert_eq!(original.unverified_contents.as_ref(), b"abc");
        assert_eq!(
            crc_trailer(original.stored_payload, original.compression),
            original.stored_checksum
        );

        file[data_offset] ^= 1;
        let changed = OfflineBlockReader::new(&file)
            .read_block_contents(handle, 3)
            .unwrap();
        assert_eq!(changed.unverified_contents.as_ref(), b"`bc");
        assert_eq!(changed.stored_checksum, checksum);
        assert_ne!(
            crc_trailer(changed.stored_payload, changed.compression),
            changed.stored_checksum
        );
    }
}
