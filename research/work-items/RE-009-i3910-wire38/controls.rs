// Tests included in a disposable copy of archive-block/checked.rs.
#[cfg(test)]
mod wire38 {
    use super::*;
    use crate::transaction::*;
    use crate::wire::{BlockBodyWire, SealedHeaderWire};
    use alloy_consensus::Transaction;
    use alloy_eips::eip4895::{Withdrawal, Withdrawals};
    use alloy_primitives::{Bytes, Signature, TxKind, U256, keccak256};
    use alloy_rlp::Encodable;
    use std::mem::{offset_of, size_of};

    fn row() -> SealedBlockWire {
        let header = Header {
            number: 42,
            state_root: B256::ZERO,
            ..Default::default()
        };
        SealedBlockWire {
            header: SealedHeaderWire {
                hash: header.hash_slow(),
                header,
            },
            body: BlockBodyWire {
                transactions: vec![],
                ommers: vec![],
                withdrawals: None,
            },
        }
    }

    #[test]
    fn layouts_consumed_by_admission() {
        type Body = BlockBody<SignedTransaction>;
        assert_eq!(size_of::<Header>(), 0x300);
        assert_eq!(size_of::<TransactionSignedWire>(), 0x130);
        assert_eq!(size_of::<SignedTransaction>(), 0x150);
        assert_eq!(offset_of!(SealedBlockWire, header), 0);
        assert_eq!(offset_of!(SealedBlockWire, body), 0x320);
        assert_eq!(offset_of!(SealedHeaderWire, hash), 0x300);
        assert_eq!(offset_of!(SealedHeaderWire, header), 0);
        assert_eq!(offset_of!(CheckedBlock, sealed), 0);
        assert_eq!(offset_of!(CheckedBlock, body), 0x330);
        assert_eq!(offset_of!(Body, transactions), 0);
        assert_eq!(offset_of!(Body, ommers), 24);
        assert_eq!(offset_of!(Body, withdrawals), 48);
        assert_eq!(offset_of!(BlockBodyWire, transactions), 0);
        assert_eq!(offset_of!(BlockBodyWire, ommers), 24);
        assert_eq!(offset_of!(BlockBodyWire, withdrawals), 48);
        assert_eq!(size_of::<Body>(), 72);
        assert_eq!(size_of::<CheckedBlock>(), 0x378);
        assert_eq!(size_of::<SealedBlockWire>(), 0x368);
    }

    fn pair(n: u8) -> TransactionSignedWire {
        let value = U256::from(0x1234);
        let input = Bytes::from(vec![0xf1, n, 0x82]);
        let to = Address::repeat_byte(87);
        let nonce = u64::from(n);
        let chain_id = 144;
        let gas_limit = 32222;
        let gas_price = 36;
        let access_list = Default::default();
        let max_priority_fee_per_gas = 314;
        let max_fee_per_gas = 1024;
        let transaction = match n {
            0 => TransactionWire::Legacy(TxLegacyWire {
                chain_id: Some(chain_id),
                nonce,
                gas_limit,
                gas_price,
                to: TxKind::Call(to),
                value,
                input,
            }),
            1 => TransactionWire::Eip2930(TxEip2930Wire {
                chain_id,
                nonce,
                gas_limit,
                gas_price,
                to: TxKind::Call(to),
                access_list,
                value,
                input,
            }),
            2 => TransactionWire::Eip1559(TxEip1559Wire {
                chain_id,
                nonce,
                gas_limit,
                max_priority_fee_per_gas,
                max_fee_per_gas,
                to: TxKind::Call(to),
                value,
                access_list,
                input,
            }),
            3 => TransactionWire::Eip4844(TxEip4844Wire {
                chain_id,
                nonce,
                gas_limit,
                max_priority_fee_per_gas,
                max_fee_per_gas,
                to,
                value,
                access_list,
                input,
                blob_versioned_hashes: vec![B256::repeat_byte(0x11), B256::repeat_byte(0x22)],
                max_fee_per_blob_gas: 480,
            }),
            4 => TransactionWire::Eip7702(TxEip7702Wire {
                chain_id,
                nonce,
                gas_limit,
                max_priority_fee_per_gas,
                max_fee_per_gas,
                to,
                value,
                access_list,
                input,
                authorization_list: vec![],
            }),
            _ => unreachable!(),
        };
        let signature = Signature::new(U256::from(100 + n), U256::from(20 + n), n % 2 != 0);
        TransactionSignedWire {
            signature,
            transaction,
        }
    }

    #[test]
    fn signed_pair_order_and_optional_moves() {
        for count in [0, 1, 5, 13] {
            for withdrawals in [
                None,
                Some(vec![]),
                Some(vec![Withdrawal {
                    index: 105,
                    validator_index: 6,
                    address: Address::repeat_byte(77),
                    amount: 315,
                }]),
            ] {
                let mut w = row();
                w.body.transactions = (0..count).map(|k| pair(k % 5)).collect();
                w.body.ommers = vec![
                    Header::default(),
                    Header {
                        number: 100,
                        ..Default::default()
                    },
                ];
                let ptr = w.body.ommers.as_ptr();
                w.body.withdrawals = withdrawals.map(Withdrawals);
                let wd = w.body.withdrawals.as_ref().map(|v| v.0.as_ptr());
                let b = assemble(w);
                assert_eq!(b.body().withdrawals.as_ref().map(|v| v.0.as_ptr()), wd);
                assert_eq!(b.body().ommers.as_ptr(), ptr);
                assert_eq!(b.body().ommers[1].number, 100);
                assert_eq!(b.body().transactions.len(), usize::from(count));
                for (i, tx) in b.body().transactions.iter().enumerate() {
                    let n = (i % 5) as u8;
                    assert_eq!(tx.tx_type() as u8, n);
                    assert_eq!(tx.signature(), &pair(n).signature);
                    assert_eq!(tx.nonce(), u64::from(n));
                    assert_eq!(tx.chain_id(), Some(144));
                    assert_eq!(tx.input().as_ref(), &[0xf1, n, 0x82]);
                    assert_eq!(tx.value(), U256::from(0x1234));
                    assert_eq!(tx.gas_limit(), 32222);
                    if let EthereumTxEnvelope::Eip4844(blob) = tx {
                        assert_eq!(blob.tx().max_fee_per_blob_gas, 480);
                        assert_eq!(blob.tx().blob_versioned_hashes[1], B256::repeat_byte(0x22));
                    }
                }
            }
        }
    }

    #[test]
    fn supplied_hash_preserved_before_admission() {
        assert!(CheckedBlock::try_from(row()).is_ok());
        for idx in 0..32 {
            let mut w = row();
            w.header.hash[idx] ^= 1;
            let supplied = w.header.hash;
            let b = assemble(w);
            assert_eq!(b.hash(), supplied);
            assert_ne!(b.header().hash_slow(), supplied);
            let mut wrong = row();
            wrong.header.hash = supplied;
            assert_eq!(
                CheckedBlock::try_from(wrong).unwrap_err(),
                "EVM block hash mismatch"
            );
        }
    }

    // Compute the outer list header separately. Only individual Header encoding
    // and standard library hashing are shared with the production implementation.
    fn independent_root<T: Encodable>(items: &[T]) -> B256 {
        let mut payload = Vec::new();
        for h in items {
            h.encode(&mut payload);
        }
        let len = payload.len();
        let mut raw = Vec::new();
        if len <= 55 {
            raw.push(0xc0 + len as u8);
        } else {
            let be = len.to_be_bytes();
            let first = be.iter().position(|b| *b != 0).unwrap();
            raw.push(0xf7 + (be.len() - first) as u8);
            raw.extend_from_slice(&be[first..]);
        }
        raw.extend_from_slice(&payload);
        keccak256(&raw)
    }

    #[test]
    fn generic_list_prefix_boundaries() {
        for size in [0, 1, 55, 56, 255, 256, 65535, 65536] {
            let singles = vec![2u8; size];
            assert_eq!(independent_root(&singles), calculate_ommers_root(&singles));
        }
    }

    #[test]
    fn named_and_compact_corruption() {
        for named in [false, true] {
            let encode = |w: &SealedBlockWire| {
                if named {
                    rmp_serde::to_vec_named(w).unwrap()
                } else {
                    rmp_serde::to_vec(w).unwrap()
                }
            };
            let mut w = row();
            let bytes = encode(&w);
            let checked: CheckedBlock = rmp_serde::from_slice(&bytes).unwrap();
            assert_eq!(checked.hash(), w.header.hash);
            assert!(rmp_serde::from_slice::<CheckedBlock>(&bytes[..bytes.len() - 1]).is_err());
            w.header.hash[31] ^= 1;
            let wrong = encode(&w);
            assert!(rmp_serde::from_slice::<SealedBlockWire>(&wrong).is_ok());
            let err = rmp_serde::from_slice::<CheckedBlock>(&wrong).unwrap_err();
            assert!(err.to_string().contains("EVM block hash mismatch"));
        }
    }

    #[test]
    fn header_lists_and_nonempty_rejection() {
        for n in [0, 1, 2, 131, 133] {
            let mut w = row();
            w.body.ommers = (0..n)
                .map(|i| Header {
                    number: i,
                    ..Default::default()
                })
                .collect();
            let expected = independent_root(&w.body.ommers);
            assert_eq!(calculate_ommers_root(&w.body.ommers), expected);
            w.header.header.ommers_hash = expected;
            w.header.hash = w.header.header.hash_slow();
            let result = CheckedBlock::try_from(w);
            if n == 0 {
                assert!(result.is_ok());
            } else {
                assert_eq!(result.unwrap_err(), "EVM block hash mismatch");
            }
        }
    }
}
