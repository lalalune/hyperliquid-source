// RE-011 #3918. Synthetic in-memory rows, including every branch of TransactionSigned.
#[cfg(test)]
mod row_checks {
    use super::*;
    use std::sync::OnceLock;

    fn signed<T>(tx: T, populated: bool) -> Signed<T> {
        let hash = OnceLock::new();
        if populated {
            hash.set([17; 32]).unwrap();
        }
        Signed {
            tx,
            signature: Signature {
                y_parity: true,
                r: [18; 4],
                s: [19; 4],
            },
            hash,
        }
    }

    fn list() -> AccessList {
        vec![AccessListItem {
            address: [20; 20],
            storage_keys: vec![[21; 32]],
        }]
    }

    fn sample(populated: bool) -> Vec<Tx> {
        vec![
            Tx::Legacy(signed(
                TxLegacyWire {
                    chain_id: Some(1),
                    nonce: 2,
                    gas_price: 3,
                    gas_limit: 4,
                    to: TxKind::Create,
                    value: [5; 4],
                    input: Bytes(checks::buffer()),
                },
                populated,
            )),
            Tx::Eip2930(signed(
                TxEip2930Wire {
                    chain_id: 1,
                    nonce: 3,
                    gas_price: 3,
                    gas_limit: 4,
                    to: TxKind::Call([4; 20]),
                    value: [5; 4],
                    access_list: list(),
                    input: Bytes(checks::buffer()),
                },
                populated,
            )),
            Tx::Eip1559(signed(
                TxEip1559Wire {
                    chain_id: 1,
                    nonce: 4,
                    gas_limit: 4,
                    max_fee_per_gas: 5,
                    max_priority_fee_per_gas: 6,
                    to: TxKind::Create,
                    value: [7; 4],
                    access_list: list(),
                    input: Bytes(checks::buffer()),
                },
                populated,
            )),
            Tx::Eip4844(signed(
                TxEip4844Wire {
                    chain_id: 1,
                    nonce: 5,
                    gas_limit: 4,
                    max_fee_per_gas: 5,
                    max_priority_fee_per_gas: 6,
                    to: [8; 20],
                    value: [7; 4],
                    access_list: list(),
                    input: Bytes(checks::buffer()),
                    blob_versioned_hashes: vec![[9; 32], [10; 32]],
                    max_fee_per_blob_gas: u128::MAX,
                },
                populated,
            )),
            Tx::Eip7702(signed(
                TxEip7702 {
                    chain_id: 1,
                    nonce: 6,
                    gas_limit: 4,
                    max_fee_per_gas: 5,
                    max_priority_fee_per_gas: 6,
                    to: [8; 20],
                    value: [7; 4],
                    access_list: list(),
                    input: Bytes(checks::buffer()),
                    authorization_list: vec![SignedAuthorization {
                        inner: Authorization {
                            chain_id: [1; 4],
                            address: [11; 20],
                            nonce: 12,
                        },
                        y_parity: 1,
                        r: [13; 4],
                        s: [14; 4],
                    }],
                },
                populated,
            )),
        ]
    }

    fn check<T>(first: &Signed<T>, second: &Signed<T>, populated: bool) {
        assert_eq!(second.signature.r, [18; 4]);
        assert_eq!(second.signature.s, [19; 4]);
        assert!(second.signature.y_parity);
        assert_eq!(first.hash.get(), second.hash.get());
        if populated {
            assert_eq!(second.hash.get(), Some(&[17; 32]));
        } else {
            assert!(second.hash.get().is_none());
            second.hash.set([0; 32]).unwrap();
            assert!(first.hash.get().is_none());
        }
    }

    fn access(first: &AccessList, second: &AccessList) {
        assert_ne!(first.as_ptr(), second.as_ptr());
        assert_ne!(
            first[0].storage_keys.as_ptr(),
            second[0].storage_keys.as_ptr()
        );
        assert_eq!(second[0].address, [20; 20]);
        assert_eq!(second[0].storage_keys, [[21; 32]]);
    }

    #[test]
    fn five_variants_preserve_tags_and_clone_ownership() {
        for cached in [false, true] {
            let rows = sample(cached);
            let copy = rows.clone();
            assert_eq!(copy.len(), 5);
            assert_ne!(copy.as_ptr(), rows.as_ptr());
            for (a, b) in rows.iter().zip(&copy) {
                match (a, b) {
                    (Tx::Legacy(x), Tx::Legacy(y)) => {
                        check(x, y, cached);
                        assert_eq!(y.tx.nonce, 2);
                        assert_eq!(y.tx.chain_id, Some(1));
                    }
                    (Tx::Eip2930(x), Tx::Eip2930(y)) => {
                        check(x, y, cached);
                        access(&x.tx.access_list, &y.tx.access_list);
                        assert_eq!(y.tx.nonce, 3);
                    }
                    (Tx::Eip1559(x), Tx::Eip1559(y)) => {
                        check(x, y, cached);
                        access(&x.tx.access_list, &y.tx.access_list);
                        assert_eq!(y.tx.nonce, 4);
                    }
                    (Tx::Eip4844(x), Tx::Eip4844(y)) => {
                        check(x, y, cached);
                        access(&x.tx.access_list, &y.tx.access_list);
                        assert_eq!(y.tx.nonce, 5);
                        assert_eq!(y.tx.max_fee_per_blob_gas, u128::MAX);
                        assert_ne!(
                            x.tx.blob_versioned_hashes.as_ptr(),
                            y.tx.blob_versioned_hashes.as_ptr()
                        );
                        assert_eq!(y.tx.blob_versioned_hashes, [[9; 32], [10; 32]]);
                    }
                    (Tx::Eip7702(x), Tx::Eip7702(y)) => {
                        check(x, y, cached);
                        access(&x.tx.access_list, &y.tx.access_list);
                        assert_eq!(y.tx.nonce, 6);
                        assert_ne!(
                            x.tx.authorization_list.as_ptr(),
                            y.tx.authorization_list.as_ptr()
                        );
                        assert_eq!(y.tx.authorization_list[0].inner.nonce, 12);
                        assert_eq!(y.tx.authorization_list[0].r, [13; 4]);
                    }
                    _ => panic!("changed transaction variant"),
                }
            }
        }
    }
}
