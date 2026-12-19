use alloy_primitives::{Bytes, TxKind, U256};
use evm_ser_wire::{TransactionSigned, TransactionWire, TxLegacyWire};
use serde::Serialize;

#[test]
fn record_offsets() {
    assert_eq!(std::mem::size_of::<TransactionSigned>(), 304);
    assert_eq!(std::mem::offset_of!(TransactionSigned, signature), 224);
    assert_eq!(std::mem::offset_of!(TransactionSigned, transaction), 0);
}

#[test]
fn singleton_map_even_for_positional_data() {
    let tx = TransactionWire::Legacy(TxLegacyWire {
        chain_id: None,
        nonce: 0,
        gas_price: u128::MAX,
        gas_limit: u64::MAX,
        to: TxKind::Create,
        value: U256::ZERO,
        input: Bytes::new(),
    });
    let by_ref = rmp_serde::to_vec(&tx).unwrap();
    let named = rmp_serde::to_vec_named(&tx).unwrap();
    let mut owned = rmp_serde::Serializer::new(Vec::new());
    tx.serialize(&mut owned).unwrap();
    assert_eq!(by_ref, owned.into_inner());
    for bytes in [by_ref, named] {
        assert_eq!(&bytes[..8], b"\x81\xa6Legacy");
    }
}
