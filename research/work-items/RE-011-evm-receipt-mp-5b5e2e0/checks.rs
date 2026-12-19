
#[test]
fn receipt_offsets() {
    assert_eq!(std::mem::size_of::<Receipt>(), 40);
    assert_eq!(std::mem::offset_of!(Receipt, logs), 0);
    assert_eq!(std::mem::offset_of!(Receipt, cumulative_gas_used), 24);
    assert_eq!(std::mem::offset_of!(Receipt, success), 32);
    assert_eq!(std::mem::offset_of!(Receipt, tx_type), 33);
}

#[test]
fn receipt_fields() {
    for (tx_type, tag, gas) in [
        (TxType::Legacy, "Legacy", 0),
        (TxType::Eip2930, "Eip2930", 127),
        (TxType::Eip1559, "Eip1559", 128),
        (TxType::Eip4844, "Eip4844", 65536),
        (TxType::Eip7702, "Eip7702", u64::MAX),
    ] {
        let row = Receipt {
            tx_type,
            success: gas % 2 != 0,
            cumulative_gas_used: gas,
            logs: vec![],
        };
        let seq = rmp_serde::to_vec(&row).unwrap();
        let mut writer = rmp_serde::Serializer::new(Vec::new());
        row.serialize(&mut writer).unwrap();
        assert_eq!(writer.into_inner(), seq);
        let mut expected = vec![0x94, 0xa0 + tag.len() as u8];
        expected.extend_from_slice(tag.as_bytes());
        expected.push(if row.success { 0xc3 } else { 0xc2 });
        match gas {
            0..=127 => expected.push(gas as u8),
            128 => expected.extend([0xcc, 128]),
            65536 => expected.extend([0xce, 0, 1, 0, 0]),
            _ => {
                expected.push(0xcf);
                expected.extend([255; 8]);
            }
        }
        expected.push(0x90);
        assert_eq!(seq, expected);
        let map = rmp_serde::to_vec_named(&row).unwrap();
        assert!(map.starts_with(b"\x84\xa7tx_type"));
        assert!(map.windows(8).any(|s| s == b"\xa7success"));
        assert!(map.windows(20).any(|s| s == b"\xb3cumulative_gas_used"));
        assert!(map.ends_with(b"\xa4logs\x90"));
    }
}
