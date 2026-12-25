use super::*;
use alloy_consensus::{TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxLegacy};
use alloy_primitives::TxKind;
use wire::{Receipt, TransactionWire};

const TO: Address = Address::repeat_byte(0x7a);

fn shared() -> Arc<Shared> {
    Arc::new(Shared { inner: [0; 38], lock: LockId([0; 4]) })
}

fn block(number: u64) -> Block {
    Block {
        header: SealedHeader { header: Header { number, ..Default::default() }, hash: Default::default() },
        body: Body { transactions: vec![], ommers: vec![], withdrawals: None },
    }
}

fn legacy(to: TxKind, input: &'static [u8], from: Option<Address>) -> SystemTx {
    let tx = TxLegacy { gas_price: 9, to, input: Bytes::from_static(input), ..Default::default() };
    let logs = vec![Log::new_unchecked(TO, vec![B256::ZERO], Bytes::from_static(b"log"))];
    let receipt = Receipt { logs, cumulative_gas_used: 1, tx_type: 0, success: true };
    SystemTx { tx: TransactionWire::Legacy(tx), receipt: Some(receipt), from }
}

#[test]
fn sender_precedence() {
    let given = Address::repeat_byte(5);
    let rows = vec![
        legacy(TxKind::Call(TO), b"x", Some(given)),
        legacy(TxKind::Create, b"x", Some(given)),
        legacy(TxKind::Create, b"x", None),
        legacy(TxKind::Call(TO), b"", None),
        legacy(TxKind::Call(TO), b"x", None),
    ];
    let from: Vec<_> = build(block(1), rows, &shared()).iter().map(|t| t.inner.signer()).collect();
    // The last row reaches the lookup, whose stand-in echoes the contract address.
    assert_eq!(from, [given, given, Address::ZERO, Address::repeat_byte(0x22), TO]);
}

#[test]
fn block_fields_and_hash() {
    let rows = (0..6).map(|_| legacy(TxKind::Call(TO), b"", None)).collect();
    let input = block(77);
    let hash = input.header.header.hash_slow();
    let out = build(input, rows, &shared());
    for (i, tx) in out.iter().enumerate() {
        assert_eq!((tx.transaction_index, tx.block_number), (Some(i as u64), Some(77)));
        assert_eq!(tx.block_hash, Some(hash));
        // No base fee is supplied, so the effective price is the cap.
        assert_eq!(tx.effective_gas_price, Some(9));
        assert_eq!(tx.block_timestamp, None);
        let signature = Signature::new(U256::ZERO, U256::ZERO, false);
        assert_eq!(tx.inner.signature(), &signature);
    }
    assert_eq!(out.len(), 6);
}

#[test]
fn every_type_keeps_its_payload() {
    let wires = [
        TransactionWire::Legacy(TxLegacy { nonce: 10, ..Default::default() }),
        TransactionWire::Eip2930(TxEip2930 { nonce: 11, ..Default::default() }),
        TransactionWire::Eip1559(TxEip1559 { nonce: 12, ..Default::default() }),
        TransactionWire::Eip4844(TxEip4844 { nonce: 13, ..Default::default() }),
        TransactionWire::Eip7702(TxEip7702 { nonce: 14, ..Default::default() }),
    ];
    let rows = wires.into_iter().map(|tx| SystemTx { tx, receipt: None, from: Some(TO) }).collect();
    let out = build(block(0), rows, &shared());
    let seen: Vec<_> = out.iter().map(|t| (t.inner.tx_type() as u8, t.inner.nonce())).collect();
    assert_eq!(seen, [(0, 10), (1, 11), (2, 12), (3, 13), (4, 14)]);
}

#[test]
fn no_rows() {
    let out = build(block(3), vec![], &shared());
    assert_eq!((out.len(), out.capacity()), (0, 0));
}
