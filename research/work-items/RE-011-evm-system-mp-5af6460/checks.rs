
#[test]
fn system_offsets() {
    assert_eq!(std::mem::size_of::<SystemTx>(), 288);
    assert_eq!(std::mem::offset_of!(SystemTx, tx), 0);
    assert_eq!(std::mem::offset_of!(SystemTx, receipt), 224);
    assert_eq!(std::mem::offset_of!(SystemTx, from), 264);
}

#[test]
fn system_tx_fields() {
    for present in [false, true] {
        let record = SystemTx {
            tx: TransactionWire::Legacy(TxLegacyWire {
                chain_id: None,
                nonce: u64::MAX,
                gas_price: 0,
                gas_limit: 1,
                to: TxKind::Create,
                value: U256::ZERO,
                input: Bytes::new(),
            }),
            receipt: present.then_some(Receipt {
                tx_type: TxType::Legacy,
                success: false,
                cumulative_gas_used: u64::MAX,
                logs: vec![],
            }),
            from: present.then_some(Address::repeat_byte(0x53)),
        };
        let mut owned = rmp_serde::Serializer::new(Vec::new());
        record.serialize(&mut owned).unwrap();
        let seq = rmp_serde::to_vec(&record).unwrap();
        assert_eq!(owned.into_inner(), seq);
        assert_eq!(&seq[..9], b"\x93\x81\xa6Legacy");
        let named = rmp_serde::to_vec_named(&record).unwrap();
        assert_eq!(&named[..12], b"\x83\xa2tx\x81\xa6Legacy");
        assert!(named.windows(8).any(|s| s == b"\xa7receipt"));
        if present {
            assert_eq!(&named[named.len()-27..named.len()-20], b"\xa4from\xc4\x14");
            assert!(named.ends_with(&[0x53; 20]));
            assert!(seq.ends_with(&[0x53; 20]));
        } else {
            assert!(named.ends_with(b"\xa7receipt\xc0\xa4from\xc0"));
            assert!(seq.ends_with(b"\xc0\xc0"));
        }
    }
}
