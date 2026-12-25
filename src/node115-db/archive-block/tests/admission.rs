#[path = "support/admission.rs"]
mod fixture;
#[allow(dead_code)]
mod support;
use alloy_consensus::{
    EMPTY_ROOT_HASH, Header,
    proofs::{calculate_ommers_root, calculate_withdrawals_root},
};
use alloy_eips::{
    eip2718::Encodable2718,
    eip4895::{Withdrawal, Withdrawals},
};
use alloy_primitives::{Address, B256, keccak256};
use fixture::empty_archive;
use node115_archive_block::{
    EvmBlockWire,
    checked::{CheckedArchiveRow, CheckedBlock, SignedTransaction},
    wire::*,
};

fn unpack(number: u8) -> SealedBlockWire {
    let EvmBlockWire::Reth115(block) = ArchiveRow::decode(&empty_archive(number)).unwrap().block;
    block
}

fn reseal(mut block: SealedBlockWire) -> bool {
    block.header.hash = block.header.header.hash_slow();
    CheckedBlock::try_from(block).is_ok()
}

#[test]
fn check_archive_before_accepting_the_remaining_fields() {
    for number in [0, 1, 127] {
        let bytes = empty_archive(number);
        let row = CheckedArchiveRow::decode(&bytes).unwrap();
        let EvmBlockWire::Reth115(block) = row.block;
        assert_eq!(block.hash(), block.header().hash_slow());
        assert_eq!(block.header().number, number as u64);
        assert!(block.body().transactions.is_empty());
        let mut bad = bytes.clone();
        bad[14] ^= 1;
        assert!(ArchiveRow::decode(&bad).is_ok());
        assert!(CheckedArchiveRow::decode(&bad).is_err());
        bad.truncate(bad.len() - 4);
        assert!(
            CheckedArchiveRow::decode(&bad)
                .unwrap_err()
                .to_string()
                .contains("EVM block hash mismatch")
        );
        for n in 0..bytes.len() {
            assert!(CheckedArchiveRow::decode(&bytes[..n]).is_err());
        }
    }
    assert!(CheckedArchiveRow::decode(&support::archive()).is_err());
}

#[test]
fn independent_root_mismatches_under_recomputed_hashes() {
    for number in [0, 1] {
        for edit in [
            |h: &mut Header| h.state_root = B256::repeat_byte(7),
            |h: &mut Header| h.ommers_hash = B256::ZERO,
            |h: &mut Header| h.transactions_root = B256::ZERO,
            |h: &mut Header| h.withdrawals_root = Some(B256::ZERO),
        ] {
            let mut b = unpack(number);
            edit(&mut b.header.header);
            assert!(!reseal(b));
        }
        let mut b = unpack(number);
        b.header.header.receipts_root = B256::repeat_byte(7);
        assert!(reseal(b));
        let mut b = unpack(number);
        b.body.ommers.push(Header::default());
        b.header.header.ommers_hash = calculate_ommers_root(&b.body.ommers);
        assert!(!reseal(b));
    }
}

#[test]
fn genesis_override_and_nonzero_withdrawals_presence() {
    let mut genesis = unpack(0);
    genesis.header.header.withdrawals_root = None;
    assert!(!reseal(genesis));
    let w = Withdrawals(vec![Withdrawal {
        index: 1,
        validator_index: 2,
        address: Address::ZERO,
        amount: 3,
    }]);
    let root = calculate_withdrawals_root(&w);
    assert_ne!(root, EMPTY_ROOT_HASH);
    for (number, body, header, expect) in [
        (0, Some(w.clone()), Some(EMPTY_ROOT_HASH), true),
        (0, Some(w.clone()), Some(root), false),
        (1, None, Some(EMPTY_ROOT_HASH), false),
        (1, Some(Withdrawals::default()), None, false),
        (1, Some(Withdrawals::default()), Some(EMPTY_ROOT_HASH), true),
        (1, Some(w.clone()), Some(EMPTY_ROOT_HASH), false),
        (1, Some(w), Some(root), true),
    ] {
        let mut b = unpack(number);
        b.body.withdrawals = body;
        b.header.header.withdrawals_root = header;
        assert_eq!(reseal(b), expect);
    }
}

fn signed_pair(name: &str) -> TransactionSignedWire {
    let mut input = vec![0x92, 0x93];
    input.extend(support::bin(32, 1));
    input.extend(support::bin(32, 2));
    input.extend(support::bin(8, 0));
    input.extend(support::transaction(name));
    rmp_serde::from_slice(&input).unwrap()
}

// #115 0x176d6c0 returns a populated hash cell. Signed::map preserves it.
// A transparent wrapper counts fallback calculations without modifying a transaction.
fn fallback_hashes<T>(signed: alloy_consensus::Signed<T>, expected: B256) -> usize
where
    T: alloy_consensus::transaction::TxHashable<alloy_primitives::Signature>,
{
    use alloy_consensus::transaction::TxHashable;
    use alloy_eips::Typed2718;
    use alloy_primitives::Signature;
    use std::cell::Cell;

    struct Counted<T>(T, Cell<usize>);

    impl<T: Typed2718> Typed2718 for Counted<T> {
        fn ty(&self) -> u8 {
            self.0.ty()
        }
    }

    impl<T: TxHashable<Signature>> TxHashable<Signature> for Counted<T> {
        fn tx_hash_with_type(&self, signature: &Signature, ty: u8) -> B256 {
            self.1.set(self.1.get() + 1);
            self.0.tx_hash_with_type(signature, ty)
        }
    }

    let checked = signed.map(|tx| Counted(tx, Cell::new(0)));
    assert_eq!(*checked.hash(), expected);
    assert_eq!(*checked.hash(), expected);
    checked.tx().1.get()
}

#[test]
fn archive_conversion_returns_populated_transaction_hashes() {
    use alloy_consensus::Signed;
    let mut counts = Vec::new();
    for name in ["Legacy", "Eip2930", "Eip1559", "Eip4844", "Eip7702"] {
        let pair = signed_pair(name);
        let expected = keccak256(SignedTransaction::from(pair.clone()).encoded_2718());
        let n = match SignedTransaction::from(pair) {
            SignedTransaction::Legacy(tx) => {
                let cold = Signed::new_unhashed(tx.tx().clone(), *tx.signature());
                assert_eq!(fallback_hashes(cold, expected), 1);
                fallback_hashes(tx, expected)
            }
            SignedTransaction::Eip2930(tx) => fallback_hashes(tx, expected),
            SignedTransaction::Eip1559(tx) => fallback_hashes(tx, expected),
            SignedTransaction::Eip4844(tx) => fallback_hashes(tx, expected),
            SignedTransaction::Eip7702(tx) => fallback_hashes(tx, expected),
        };
        counts.push(n);
    }
    assert_eq!(counts, [0; 5]);
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
#[test]
fn archive_authorization_stride_and_writer_offsets() {
    use node115_archive_block::transaction::SignedAuthorizationWire as Wire;
    use std::mem::{offset_of, size_of};

    // 0x52818e0 walks the vector. 0x5b64580 emits these six fields in order.
    assert_eq!(size_of::<Wire>(), 128);
    assert_eq!(
        [
            offset_of!(Wire, chain_id),
            offset_of!(Wire, address),
            offset_of!(Wire, nonce),
            offset_of!(Wire, y_parity),
            offset_of!(Wire, r),
            offset_of!(Wire, s),
        ],
        [0, 104, 96, 124, 32, 64],
    );
}

#[test]
fn authorization_records_reach_the_checked_transaction_in_order() {
    use alloy_eips::eip7702::{Authorization, SignedAuthorization};
    use alloy_primitives::U256;
    use node115_archive_block::transaction::{SignedAuthorizationWire, TransactionWire};

    // Admission carries every u8 through, including values outside {0, 1}.
    let expected: Vec<_> = (0..=u8::MAX)
        .map(|parity| {
            let i = U256::from(parity);
            SignedAuthorization::new_unchecked(
                Authorization {
                    chain_id: U256::MAX - i,
                    address: Address::repeat_byte(parity),
                    nonce: u64::MAX - u64::from(parity),
                },
                parity,
                i,
                i + U256::ONE,
            )
        })
        .collect();
    let mut pair = signed_pair("Eip7702");
    let TransactionWire::Eip7702(tx) = &mut pair.transaction else {
        unreachable!()
    };
    tx.authorization_list = expected.iter().map(SignedAuthorizationWire::from).collect();
    for encoded in [rmp_serde::to_vec(&pair), rmp_serde::to_vec_named(&pair)] {
        let wire: TransactionSignedWire = rmp_serde::from_slice(&encoded.unwrap()).unwrap();
        assert_eq!(wire, pair);
        let signed = SignedTransaction::from(wire);
        let digest = keccak256(signed.encoded_2718());
        let SignedTransaction::Eip7702(tx) = signed else {
            unreachable!()
        };
        assert_eq!(tx.tx().authorization_list, expected);
        assert_eq!(fallback_hashes(tx, digest), 0);
    }
}

#[test]
fn all_five_signed_payloads_feed_the_ordered_trie() {
    for (tag, name) in ["Legacy", "Eip2930", "Eip1559", "Eip4844", "Eip7702"]
        .into_iter()
        .enumerate()
    {
        let read = || signed_pair(name);
        let envelope = SignedTransaction::from(read()).encoded_2718();
        if tag == 0 {
            assert!(envelope[0] >= 0xc0)
        } else {
            assert_eq!(envelope[0], tag as u8);
        }
        // Single leaf, compact path 0x20 followed by RLP(0).
        let n = u8::try_from(envelope.len()).unwrap();
        assert!((56..=250).contains(&n));
        let mut leaf = vec![0xf8, n + 5, 0x82, 0x20, 0x80, 0xb8, n];
        leaf.extend(envelope);
        let mut b = unpack(1);
        b.body.transactions.push(read());
        assert!(!reseal(b));
        let mut b = unpack(1);
        b.body.transactions.push(read());
        b.header.header.transactions_root = keccak256(leaf);
        assert!(reseal(b), "{name}");
    }
}

#[test]
fn map_sort_duplicates_and_two_storage_modes() {
    for n in [0, 1, 2, 20, 21, 63, 64, 65, 128] {
        let mut v = vec![0xde, 0, n];
        for i in (0..n).rev() {
            v.extend(support::bin(20, i));
            v.push(0x80);
        }
        let map = rmp_serde::from_slice::<ReadPrecompileCalls>(&v).unwrap().0;
        assert_eq!(map.is_large(), n > 64);
        assert!(map.iter().map(|(k, _)| k[0]).eq(0..n));
        if n > 0 {
            v[2] += 1;
            v.extend(support::bin(20, n - 1));
            v.push(0x90);
            assert!(rmp_serde::from_slice::<ReadPrecompileCalls>(&v).is_err());
        }
    }
}

#[test]
fn x86_64_row_strides() {
    assert_eq!(size_of::<TransactionSignedWire>(), 0x130);
    assert_eq!(size_of::<SignedTransaction>(), 0x150);
    assert_eq!(size_of::<SealedBlockWire>(), 0x368);
    assert_eq!(size_of::<CheckedBlock>(), 0x378);
    assert_eq!(size_of::<ReadPrecompileCalls>(), 32);
    assert_eq!(size_of::<CheckedArchiveRow>(), 0x3e0);
    assert_eq!(size_of::<(u64, CheckedArchiveRow)>(), 0x3e8);
}

#[test]
fn archive_header_and_body_boundaries() {
    use std::{mem::offset_of, ptr::from_ref};
    // 0x176cc20 moves the supplied hash into the header cache, shifting the
    // transaction vector. 0x230e6e0 releases each following row component.
    let wire = unpack(1);
    let ptr = from_ref(&wire).addr();
    assert_eq!(from_ref(&wire.header.header).addr() - ptr, 0);
    assert_eq!(from_ref(&wire.header.hash).addr() - ptr, 0x300);
    assert_eq!(from_ref(&wire.body.transactions).addr() - ptr, 0x320);
    let block = CheckedBlock::try_from(wire).unwrap();
    let ptr = from_ref(&block).addr();
    assert_eq!(from_ref(block.header()).addr() - ptr, 0);
    assert_eq!(from_ref(&block.body().transactions).addr() - ptr, 0x330);
    assert_eq!(offset_of!(CheckedArchiveRow, block), 0);
    assert_eq!(offset_of!(CheckedArchiveRow, receipts), 0x378);
    assert_eq!(offset_of!(CheckedArchiveRow, system_txs), 0x390);
    assert_eq!(offset_of!(CheckedArchiveRow, read_precompile_calls), 0x3a8);
    assert_eq!(size_of::<SystemTxWire>(), 0x120);
    assert_eq!(
        size_of::<(
            Address,
            UniqueMap<ReadPrecompileInput, ReadPrecompileResult>
        )>(),
        0x38
    );
}
