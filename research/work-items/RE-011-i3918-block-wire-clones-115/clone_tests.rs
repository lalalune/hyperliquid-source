// Test only. Deterministic fake buffer owner to observe clone/drop dispatch.
#[cfg(test)]
mod checks {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    static CLONES: AtomicUsize = AtomicUsize::new(0);
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    static DATA: [u8; 3] = [1, 2, 3];

    static OPS: Vtable = Vtable {
        clone: |_, ptr, len| {
            assert_eq!((ptr, len), (DATA.as_ptr(), DATA.len()));
            CLONES.fetch_add(1, SeqCst);
            buffer()
        },
        drop: |_, ptr, len| {
            assert_eq!((ptr, len), (DATA.as_ptr(), DATA.len()));
            DROPS.fetch_add(1, SeqCst);
        },
        to_vec: |_, _, _| unreachable!(),
        to_mut: |_, _, _| unreachable!(),
        unique: |_| unreachable!(),
    };

    fn buffer() -> InnerBytes {
        InnerBytes {
            ptr: DATA.as_ptr(),
            len: DATA.len(),
            data: AtomicPtr::new(std::ptr::null_mut()),
            vtable: &OPS,
        }
    }

    fn header() -> Header {
        Header {
            parent_hash: [1; 32],
            ommers_hash: [2; 32],
            beneficiary: [3; 20],
            state_root: [4; 32],
            transactions_root: [5; 32],
            receipts_root: [6; 32],
            logs_bloom: [7; 256],
            difficulty: [8; 4],
            number: 9,
            gas_limit: 10,
            gas_used: 11,
            timestamp: 12,
            extra_data: Bytes(buffer()),
            mix_hash: [13; 32],
            nonce: [14; 8],
            base_fee_per_gas: Some(u64::MAX),
            withdrawals_root: None,
            blob_gas_used: None,
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some([15; 32]),
            requests_hash: None,
            block_access_list_hash: Some([16; 32]),
            slot_number: Some(17),
        }
    }

    #[test]
    fn cached_and_uninitialized_headers_with_absent_empty_and_populated_withdrawals() {
        for hash in [None, Some([37; 32])] {
            for count in [None, Some(0), Some(3)] {
                let clones = CLONES.load(SeqCst);
                let drops = DROPS.load(SeqCst);
                let cache = once_cell::sync::OnceCell::new();
                if let Some(value) = hash {
                    cache.set(value).unwrap();
                }
                let row = Withdrawal {
                    index: 7,
                    validator_index: 8,
                    address: [9; 20],
                    amount: u64::MAX,
                };
                let source = Block {
                    header: Cached {
                        hash: cache,
                        header: header(),
                    },
                    body: Body {
                        txs: Vec::new(),
                        ommers: vec![header()],
                        withdrawals: count.map(|n| Withdrawals(vec![row; n])),
                    },
                };
                let mut b = wrapper(&source);
                assert_eq!(b.header.hash.get(), hash.as_ref());
                assert_eq!(b.header.header.base_fee_per_gas, Some(u64::MAX));
                assert_eq!(b.header.header.logs_bloom, [7; 256]);
                assert_eq!(b.header.header.requests_hash, None);
                assert_eq!(b.header.header.block_access_list_hash, Some([16; 32]));
                assert_eq!(b.body.ommers.len(), 1);
                assert_ne!(source.body.ommers.as_ptr(), b.body.ommers.as_ptr());
                assert_eq!(b.body.withdrawals.as_ref().map(|rows| rows.0.len()), count);
                if count == Some(3) {
                    b.body.withdrawals.as_mut().unwrap().0[0].amount = 0;
                    assert_eq!(
                        source.body.withdrawals.as_ref().unwrap().0[0].amount,
                        u64::MAX
                    );
                }
                drop((b, source));
                assert_eq!(CLONES.load(SeqCst) - clones, 2);
                assert_eq!(DROPS.load(SeqCst) - drops, 4);
            }
        }
    }
}
