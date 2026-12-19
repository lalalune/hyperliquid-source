#[test]
fn compact_body() {
    assert_eq!(size_of::<TransactionSigned>(), 304);
    assert_eq!(std::mem::offset_of!(TransactionSigned, signature), 224);
    assert_eq!(std::mem::offset_of!(SealedHeader, hash), 768);
    assert_eq!(std::mem::offset_of!(BlockBody, ommers), 24);
    assert_eq!(std::mem::offset_of!(BlockBody, withdrawals), 48);
    let mut body = BlockBody {
        transactions: vec![],
        ommers: vec![],
        withdrawals: None,
    };
    let encode = |b: &BlockBody| {
        let mut bytes = vec![];
        serde_json::to_writer(Buf(&mut bytes), b).unwrap();
        assert_eq!(bytes, serde_json::to_vec(b).unwrap());
        String::from_utf8(bytes).unwrap()
    };
    assert_eq!(
        encode(&body),
        r#"{"transactions":[],"ommers":[],"withdrawals":null}"#
    );
    body.withdrawals = Some(Withdrawals(vec![]));
    assert_eq!(
        encode(&body),
        r#"{"transactions":[],"ommers":[],"withdrawals":[]}"#
    );
    for nonce in [0, u64::MAX] {
        body.transactions.push(TransactionSigned {
            signature: Signature {
                r: U256([0; 4]),
                s: U256([0; 4]),
                y_parity: false,
            },
            transaction: TransactionWire::Legacy(TxLegacyWire {
                chain_id: None,
                nonce,
                gas_price: u128::MAX,
                gas_limit: 0,
                to: None,
                value: U256([0; 4]),
                input: Data(std::num::NonZeroUsize::MIN, &[], std::cell::Cell::new(0)),
            }),
        });
    }
    let text = encode(&body);
    assert_eq!(text.matches(r#"{"signature":"#).count(), 2);
    assert_eq!(text.matches(r#","transaction":{"Legacy":"#).count(), 2);
    assert!(text.contains(r#""nonce":"0xffffffffffffffff""#));
    assert!(text.contains(r#""gasPrice":"0xffffffffffffffffffffffffffffffff""#));
}
