#![forbid(unsafe_code)]
use std::mem::{offset_of, size_of};
use alloy_eips::eip7702::{Authorization, SignedAuthorization};
use alloy_primitives::{Address, Signature, U256};
use rmp_serde::{from_slice, to_vec, to_vec_named};
use original::transaction::{TransactionWire, TxEip7702Wire};
use retained::transaction::{SignedAuthorizationWire, TransactionWire as Retained};
use retained::wire::{SystemTxWire, TransactionSignedWire};

fn sample(n: usize) -> TransactionWire {
    let authorization_list = (0..n)
        .map(|index| {
            SignedAuthorization::new_unchecked(
                Authorization {
                    chain_id: U256::MAX - U256::from(index),
                    address: Address::repeat_byte(index as u8),
                    nonce: u64::MAX - index as u64,
                },
                index as u8,
                U256::from(index),
                U256::from(index + 1),
            )
        })
        .collect();
    TransactionWire::Eip7702(TxEip7702Wire {
        chain_id: 1,
        nonce: 2,
        gas_limit: 3,
        max_fee_per_gas: 4,
        max_priority_fee_per_gas: 5,
        to: Address::ZERO,
        value: U256::from(7),
        access_list: Default::default(),
        authorization_list,
        input: vec![0, 1, 2].into(),
    })
}

#[test]
fn layout_corresponds_to_writer_and_drop() {
    let fields = [
        offset_of!(SignedAuthorizationWire, chain_id),
        offset_of!(SignedAuthorizationWire, address),
        offset_of!(SignedAuthorizationWire, nonce),
        offset_of!(SignedAuthorizationWire, y_parity),
        offset_of!(SignedAuthorizationWire, r),
        offset_of!(SignedAuthorizationWire, s),
    ];
    let lengths = [
        size_of::<SignedAuthorization>(), size_of::<SignedAuthorizationWire>(),
        size_of::<TransactionWire>(), size_of::<Retained>(),
        size_of::<SystemTxWire>(), offset_of!(SystemTxWire, receipt),
    ];
    println!("alloy, wire, transaction x 2, system, receipt offset {lengths:?} fields {fields:?}");
    assert_eq!(lengths, [136, 128, 224, 224, 288, 224]);
    assert_eq!(fields, [0, 104, 96, 124, 32, 64]);
    assert_eq!(offset_of!(SystemTxWire, tx), 0);
}

#[test]
fn same_wire_payload_and_converted_fields_for_all_parity_bytes() {
    for n in [0, 1, 2, 127, 128, 256] {
        let before = sample(n);
        for named in [false, true] {
            let data = if named { to_vec_named(&before) } else { to_vec(&before) }.unwrap();
            let after: Retained = from_slice(&data).unwrap();
            let encoded = if named { to_vec_named(&after) } else { to_vec(&after) }.unwrap();
            assert_eq!(data, encoded);
            assert_eq!(from_slice::<TransactionWire>(&encoded).unwrap(), before);
            let TransactionWire::Eip7702(original_tx) = &before else { unreachable!() };
            let Retained::Eip7702(wire) = &after else { unreachable!() };
            for (original, held) in original_tx.authorization_list.iter().zip(&wire.authorization_list) {
                assert_eq!(&SignedAuthorizationWire::from(original), held);
            }
            let incoming = TransactionSignedWire {
                transaction: after,
                signature: Signature::new(U256::ONE, U256::ONE, false),
            };
            let converted: retained::checked::SignedTransaction = incoming.into();
            assert_eq!(converted.as_eip7702().unwrap().tx().authorization_list, original_tx.authorization_list);
        }
    }
}

#[test]
fn malformed_and_truncated_wire_agreement() {
    for mut data in [to_vec(&sample(2)).unwrap(), to_vec_named(&sample(2)).unwrap()] {
        for cut in 0..data.len() {
            assert!(from_slice::<TransactionWire>(&data[..cut]).is_err());
            assert!(from_slice::<Retained>(&data[..cut]).is_err());
        }
        for i in 0..data.len() {
            data[i] ^= 1;
            let a = from_slice::<TransactionWire>(&data);
            let b = from_slice::<Retained>(&data);
            match (a, b) {
                (Ok(x), Ok(y)) => assert_eq!(to_vec(&x).unwrap(), to_vec(&y).unwrap()),
                (Err(x), Err(y)) => assert_eq!(x.to_string(), y.to_string()),
                _ => panic!("disagreement at {i}"),
            }
            data[i] ^= 1;
        }
        println!("tested all {} proper prefixes and low-bit mutations", data.len());
    }
}
