use node115_db::rocks_db::wal_records::{WalError, ordinary_wal_records};

fn reference_wal(case: &str) -> Vec<u8> {
    let oracle =
        include_str!("../../../research/work-items/RE-009-wal-fragment-reader-115/expected.txt");
    let mut lines = oracle
        .lines()
        .skip_while(|line| line.split_whitespace().next() != Some(case));
    let header = lines.next().unwrap().split_whitespace().last().unwrap();
    let expected_size: usize = header
        .strip_prefix("physical-bytes=")
        .unwrap()
        .parse()
        .unwrap();
    let mut file = Vec::new();
    for row in lines.take_while(|row| row.starts_with("literal ") || row.starts_with("repeat ")) {
        let fields = row.split_whitespace().collect::<Vec<_>>();
        match fields.as_slice() {
            ["literal", hex] => file.extend(
                (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()),
            ),
            ["repeat", n, hex] => file.extend(std::iter::repeat_n(
                u8::from_str_radix(hex, 16).unwrap(),
                n.parse().unwrap(),
            )),
            _ => panic!("unknown reference fixture row: {row}"),
        }
    }
    assert_eq!(file.len(), expected_size);
    file
}

#[test]
fn reconstructs_complete_batches_and_checks_every_payload_byte() {
    let records = ordinary_wal_records(&reference_wal("fragmented")).unwrap();
    assert_eq!(records.len(), 2);
    for (i, row) in records.iter().enumerate() {
        assert_eq!(&row[..8], &(i as u64 + 1).to_le_bytes());
        assert_eq!(&row[8..12], &1u32.to_le_bytes());
    }
    assert_eq!(&records[0][12..], b"\x01\x05small\x02ok");
    assert_eq!(&records[1][12..22], b"\x01\x05large\xf0\xa2\x04");
    assert_eq!(&records[1][22..], vec![b'Q'; 70000]);
}

#[test]
fn reports_checksum_and_fragment_boundary_errors() {
    let mut file = reference_wal("fragmented");
    assert_eq!(
        ordinary_wal_records(&file[..65536]),
        Err(WalError::IncompleteFragment)
    );
    assert_eq!(
        ordinary_wal_records(&file[32768..]),
        Err(WalError::FragmentOrder)
    );
    let last = file.len() - 1;
    assert_eq!(
        ordinary_wal_records(&file[..last]),
        Err(WalError::IncompleteFragment)
    );
    file[last] ^= 1;
    assert_eq!(ordinary_wal_records(&file), Err(WalError::Checksum));
    assert_eq!(
        ordinary_wal_records(&file[..4]),
        Err(WalError::IncompleteHeader)
    );
    assert_eq!(ordinary_wal_records(&[]), Ok(vec![]));
}

#[test]
fn skips_the_three_byte_block_trailer_before_the_second_full_record() {
    let mut file = reference_wal("padded");
    assert_eq!(&file[32765..32768], &[0; 3]);
    let records = ordinary_wal_records(&file).unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(&records[0][18..], vec![b'P'; 32740]);
    assert_eq!(&records[1][12..], b"\x01\x01s\x01A");
    file[32766] = 1;
    assert_eq!(ordinary_wal_records(&file), Err(WalError::InvalidPadding));
}
