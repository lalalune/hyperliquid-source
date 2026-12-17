use node115_db::block_reader::{
    OfflineBlockReader,
    footer::{FooterError, TableFooter},
};

#[test]
fn locates_blocks_from_both_published_rocksdb_footer_encodings() {
    for row in
        include_str!("../../../research/work-items/RE-009-sst-footer-115/expected.txt").lines()
    {
        let fields: Vec<_> = row.split_whitespace().collect();
        let mut file = vec![0; 800];
        file[300..327].fill(1);
        file[512..577].fill(2);
        for pair in fields[4].as_bytes().chunks_exact(2) {
            file.push(u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap());
        }
        let f = TableFooter::read_block_based(&file).unwrap();
        assert_eq!(f.format_version, fields[0][1..].parse::<u32>().unwrap());
        assert_eq!(f.checksum_type, 1);
        let blocks = OfflineBlockReader::new(&file);
        assert_eq!(blocks.read_handle(f.metaindex).unwrap(), &[1; 27]);
        assert_eq!(blocks.read_handle(f.index).unwrap(), &[2; 65]);
    }
}

#[test]
fn rejects_invalid_table_identity_version_checksum_and_short_tails() {
    let mut tail = [0u8; 53];
    assert_eq!(
        TableFooter::read_block_based(&tail),
        Err(FooterError::WrongTableType)
    );
    tail[45..].copy_from_slice(&0x88e241b785f4cff7u64.to_le_bytes());
    assert_eq!(
        TableFooter::read_block_based(&tail[1..]),
        Err(FooterError::TooShort)
    );
    tail[41] = 6;
    assert_eq!(
        TableFooter::read_block_based(&tail),
        Err(FooterError::UnsupportedVersion(6))
    );
    tail[41] = 5;
    tail[0] = 5;
    assert_eq!(
        TableFooter::read_block_based(&tail),
        Err(FooterError::UnsupportedChecksum(5))
    );
}

#[test]
fn matches_reference_error_precedence_for_short_current_footers() {
    let mut tail = [0u8; 53];
    tail[45..].copy_from_slice(&0x88e241b785f4cff7u64.to_le_bytes());
    for missing in 1..=5 {
        tail[41] = 5;
        assert_eq!(
            TableFooter::read_block_based(&tail[missing..]),
            Err(FooterError::TooShort)
        );
        tail[41] = 6;
        assert_eq!(
            TableFooter::read_block_based(&tail[missing..]),
            Err(FooterError::UnsupportedVersion(6))
        );
    }
}
