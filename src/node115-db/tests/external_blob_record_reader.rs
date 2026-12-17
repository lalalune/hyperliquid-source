use node115_db::rocks_db::blob_record::{BlobError, read_external_blob};

const FIXTURE: &str = include_str!(
    "../../../research/work-items/RE-009-external-blob-record-reader-115/expected.txt"
);
fn unhex(val: &str) -> Vec<u8> {
    (0..val.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&val[i..i + 2], 16).unwrap())
        .collect()
}
fn field<'a>(word: &'a str, name: &str) -> &'a str {
    word.strip_prefix(name).unwrap()
}

#[test]
fn resolves_both_indexes_written_by_a_flushed_blob_enabled_database() {
    let mut lines = FIXTURE.lines();
    let (number, data) = lines.next().unwrap().split_once(' ').unwrap();
    let number = field(number, "file=").parse().unwrap();
    let file = unhex(field(data, "bytes="));
    let rows: Vec<_> = lines.collect();
    assert_eq!(rows.len(), 2);
    for line in rows {
        let mut row = line.split_whitespace();
        let key = unhex(field(row.next().unwrap(), "key="));
        let index = unhex(field(row.next().unwrap(), "index="));
        let expected = unhex(field(row.next().unwrap(), "value="));
        assert_eq!(
            read_external_blob(&file, number, 0, &key, &index),
            Ok(expected.as_slice())
        );
        let wrong = vec![b'?'; key.len()];
        assert_eq!(
            read_external_blob(&file, number, 0, &wrong, &index),
            Err(BlobError::WrongKey)
        );
        assert_eq!(
            read_external_blob(&file, number + 1, 0, &key, &index),
            Err(BlobError::WrongFile)
        );
        assert_eq!(
            read_external_blob(&file, number, 1, &key, &index),
            Err(BlobError::WrongFamily)
        );
        let mut compressed = index.clone();
        *compressed.last_mut().unwrap() = 1;
        assert_eq!(
            read_external_blob(&file, number, 0, &key, &compressed),
            Err(BlobError::UnsupportedCompression)
        );
        let mut extra = index.clone();
        extra.push(0);
        assert_eq!(
            read_external_blob(&file, number, 0, &key, &extra),
            Err(BlobError::BadIndex)
        );
    }

    let mut first = vec![1, number as u8, 65, 3, 0];
    for (position, error) in [
        (0, BlobError::BadHeader),
        (30, BlobError::Checksum),
        (65, BlobError::Checksum),
        (file.len() - 1, BlobError::BadFooter),
    ] {
        let mut modified = file.clone();
        modified[position] ^= 1;
        assert_eq!(
            read_external_blob(&modified, number, 0, b"one", &first),
            Err(error)
        );
    }
    let mut zero_count = file.clone();
    let footer = zero_count.len() - 32;
    zero_count[footer + 4..footer + 12].fill(0);
    // Masked CRC32C for the fixture's footer with the count set to zero.
    zero_count[footer + 28..].copy_from_slice(&0x635dde94_u32.to_le_bytes());
    assert_eq!(
        read_external_blob(&zero_count, number, 0, b"one", &first),
        Err(BlobError::BadFooter)
    );

    first[3] = 4;
    assert_eq!(
        read_external_blob(&file, number, 0, b"one", &first),
        Err(BlobError::BadRecord)
    );
    first[2] = 1;
    assert_eq!(
        read_external_blob(&file, number, 0, b"one", &first),
        Err(BlobError::BadOffset)
    );
    for tag in [0, 2] {
        assert_eq!(
            read_external_blob(&file, number, 0, b"one", &[tag]),
            Err(BlobError::UnsupportedIndex(tag))
        );
    }
    let mut file = file;
    file[12] = 1;
    first[2] = 65;
    first[3] = 3;
    assert_eq!(
        read_external_blob(&file, number, 0, b"one", &first),
        Err(BlobError::UnsupportedTtl)
    );
}
