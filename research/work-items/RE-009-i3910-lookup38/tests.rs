
#[cfg(test)]
mod tests {
    use super::*;

    fn tx(block_number: u64, index: u64) -> Option<EvmTxLookup> {
        Some(EvmTxLookup { block_number, index })
    }

    #[test]
    fn tuple_limit_and_trailing_data_are_different() {
        assert_eq!(read(None), None);
        assert_eq!(read(Some(&[0x92, 7, 19, 0xc1])), tx(7, 19));
        assert_eq!(read(Some(&[0x93, 7, 19, 0xc1])), None);
        assert_eq!(read(Some(&[0x91, 7])), None);
        assert_eq!(read(Some(&[0x92, 7, 0xff])), None);
        let mut data = vec![0x92, 0xcf];
        data.extend_from_slice(&u64::MAX.to_be_bytes());
        data.push(0xcf);
        data.extend_from_slice(&(u64::MAX - 1).to_be_bytes());
        assert_eq!(read(Some(&data)), tx(u64::MAX, u64::MAX - 1));
        for cut in 0..data.len() {
            assert_eq!(read(Some(&data[..cut])), None, "cut {cut}");
        }
    }

    #[test]
    fn field_identifiers_stop_at_duplicate_or_missing() {
        assert_eq!(read(Some(b"\x82\xa5index\x09\xabblockNumber\x2a")), tx(42,9));
        assert_eq!(read(Some(b"\x82\x01\x09\x00\x2a")), tx(42,9));
        assert_eq!(read(Some(b"\x82\xc4\x05index\x09\xc4\x0bblockNumber\x2a")), tx(42,9));
        assert_eq!(read(Some(b"\x83\x01\x09\x00\x2a\xa5index\x03")), None);
        assert_eq!(read(Some(b"\x82\xa5index\x09\xacblock_number\x2a")), None);
        assert_eq!(read(Some(b"\x82\xa5index\x09\xabblockNumber\xcf")), None);
    }

    #[test]
    fn recursive_skip_obeys_the_depth_counter() {
        for n in [0usize, 1, 28, 29, 30, 31, 32, 33] {
            let mut input = b"\x83\x00\x01\xa1x".to_vec();
            input.extend(std::iter::repeat_n(0x91, n));
            input.extend_from_slice(b"\xc0\x01\x02");
            assert_eq!(read(Some(&input)), if n < 31 { tx(1,2) } else { None }, "nested {n}");
        }
    }

    #[test]
    fn binary_sequence_checks_the_whole_payload_first() {
        assert_eq!(read(Some(&[0xc4,1,7])), None);
        assert_eq!(read(Some(&[0xc4,2,7,19])), tx(7,19));
        assert_eq!(read(Some(&[0xc4,3,7,19])), None);
        assert_eq!(read(Some(&[0xc4,3,7,19,0xff])), tx(7,19));
    }

    #[test]
    fn diagnostic_uses_the_original_pin() {
        let data: &[u8] = &[0x91, 7];
        let error = lookup::<EvmTxLookup,_>(Some(data)).unwrap_err();
        assert!(error.ends_with(": kQc="));
        assert_eq!(read(Some(data)), None);
    }
}
