use node115_db::{
    block_reader::{OfflineBlockReader, stored_block::StoredBlockError},
    rocks_db::BlockHandle,
};

#[test]
fn checks_data_blocks_written_by_all_five_reference_checksum_modes() {
    let rows =
        include_str!("../../../research/work-items/RE-009-sst-block-trailer-115/expected.txt");
    assert_eq!(rows.lines().count(), 10);
    for line in rows.lines() {
        let mut fields = line.split_whitespace();
        let kind = fields
            .next()
            .unwrap()
            .strip_prefix("type=")
            .unwrap()
            .parse()
            .unwrap();
        let length: usize = fields
            .next()
            .unwrap()
            .strip_prefix("length=")
            .unwrap()
            .parse()
            .unwrap();
        let hex = fields.next().unwrap().strip_prefix("bytes=").unwrap();
        let mut file = vec![0xab; 17];
        file.extend(
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()),
        );
        let handle = BlockHandle {
            offset: 17,
            size: length as u64,
        };
        let block = OfflineBlockReader::new(&file)
            .read_stored_block(handle, kind)
            .unwrap();
        assert_eq!(block.compression, 0);
        assert_eq!(block.payload, &file[17..17 + length]);
        for index in [17, 17 + length, file.len() - 1] {
            file[index] ^= 1;
            let r = OfflineBlockReader::new(&file).read_stored_block(handle, kind);
            if kind == 0 && index < file.len() - 4 {
                assert!(r.is_ok());
            } else {
                assert!(matches!(r, Err(StoredBlockError::ChecksumMismatch { .. })));
            }
            file[index] ^= 1;
        }
        assert_eq!(
            OfflineBlockReader::new(&file[..file.len() - 1]).read_stored_block(handle, kind),
            Err(StoredBlockError::MissingTrailer)
        );
    }
}

#[test]
fn rejects_unknown_footer_codes_and_out_of_file_handles() {
    let file = [0; 5];
    let r = OfflineBlockReader::new(&file);
    assert_eq!(
        r.read_stored_block(BlockHandle { offset: 0, size: 0 }, 9),
        Err(StoredBlockError::UnknownChecksum(9))
    );
    assert!(matches!(
        r.read_stored_block(
            BlockHandle {
                offset: u64::MAX,
                size: 1
            },
            1
        ),
        Err(StoredBlockError::Block(_))
    ));
}
