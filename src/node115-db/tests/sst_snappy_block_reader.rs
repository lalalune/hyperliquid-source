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
            assert_eq!(&*result, &plain[..size]);
            assert_eq!(matches!(result, Cow::Borrowed(_)), borrowed);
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
