#[test]
fn eip2930_keys_and_destination() {
    use alloy_primitives::{Address, Bytes, U256};
    use evm_ser_wire::{AccessList, TxEip2930Wire, TxKind};
    use std::mem::offset_of;
    assert_eq!(offset_of!(TxEip2930Wire, to), 128);
    for to in [TxKind::Create, TxKind::Call(Address::ZERO)] {
        let is_call = matches!(to, TxKind::Call(_));
        let tx = TxEip2930Wire {
            chain_id: 1,
            nonce: u64::MAX,
            gas_price: u128::MAX,
            gas_limit: 0,
            to,
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        };
        let positional = rmp_serde::to_vec(&tx).unwrap();
        let mut owned = rmp_serde::Serializer::new(Vec::new());
        tx.serialize(&mut owned).unwrap();
        assert_eq!(positional, owned.into_inner());
        let mut readable = rmp_serde::Serializer::new(Vec::new()).with_human_readable();
        tx.serialize(&mut readable).unwrap();
        let output = readable.into_inner();
        let address = b"\xd9\x2a0x0000000000000000000000000000000000000000";
        assert_eq!(output.windows(address.len()).any(|w| w == address), is_call);
        assert_eq!(positional[0], 0x98);
        let named = rmp_serde::to_vec_named(&tx).unwrap();
        assert_eq!(named[0], 0x88);
        let mut suffix = &named[1..];
        for k in [
            "chainId",
            "nonce",
            "gasPrice",
            "gas",
            "to",
            "value",
            "accessList",
            "input",
        ] {
            let key = k.as_bytes();
            let index = suffix.windows(key.len()).position(|w| w == key).unwrap();
            suffix = &suffix[index + key.len()..];
            if k == "to" {
                if is_call {
                    assert_eq!(&suffix[..2], &[0xc4, 20]);
                    assert_eq!(&suffix[2..22], &[0; 20]);
                } else {
                    assert_eq!(suffix[0], 0xc0);
                }
            }
        }
    }
}

#[test]
fn legacy_optional_chain_id_and_cardinality() {
    use alloy_primitives::{Bytes, U256};
    use evm_ser_wire::{TxLegacyWire, TxKind};
    use std::mem::offset_of;
    assert_eq!(offset_of!(TxLegacyWire, chain_id), 0);
    assert_eq!(offset_of!(TxLegacyWire, to), 112);
    for chain_id in [None, Some(0), Some(u64::MAX)] {
        let tx = TxLegacyWire {
            chain_id,
            nonce: 0,
            gas_price: u128::MAX,
            gas_limit: u64::MAX,
            to: TxKind::Create,
            value: U256::ZERO,
            input: Bytes::new(),
        };
        let fields = if chain_id.is_some() { 7 } else { 6 };
        let positional = rmp_serde::to_vec(&tx).unwrap();
        assert_eq!(positional[0], 0x90 + fields);
        let mut owned = rmp_serde::Serializer::new(Vec::new());
        tx.serialize(&mut owned).unwrap();
        assert_eq!(positional, owned.into_inner());
        let named = rmp_serde::to_vec_named(&tx).unwrap();
        assert_eq!(named[0], 0x80 + fields);
        assert_eq!(named[1..].starts_with(b"\xa7chainId"), chain_id.is_some());
        assert_eq!(named[1..].starts_with(b"\xa5nonce"), chain_id.is_none());
        assert_eq!(named.windows(7).any(|s| s == b"chainId"), chain_id.is_some());
    }
}
