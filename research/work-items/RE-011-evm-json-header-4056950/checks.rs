// MIT. Exercise only the independent Rust model.
use alt_evm_decode::{EvmDb, Header, Withdrawal};
use serde_json::from_str;

#[test]
fn marker() {
    assert!(from_str::<EvmDb>(r#"{"NoEvmDb":{}}"#).is_ok());
    for bad in [
        r#""NoEvmDb""#,
        r#"{"NoEvmDb":null}"#,
        r#"{"Other":{}}"#,
        "{}",
    ] {
        assert!(from_str::<EvmDb>(bad).is_err(), "{bad}");
    }
}

#[test]
fn withdrawal() {
    let row = r#"{"index":"0x0","validatorIndex":"0x1","address":"0x0000000000000000000000000000000000000000","amount":"0xffffffffffffffff"}"#;
    let item = from_str::<Withdrawal>(row).unwrap();
    assert_eq!(
        (item.index, item.validator_index, item.amount),
        (0, 1, u64::MAX)
    );
    for bad in [
        row.replace("validatorIndex", "validator_index"),
        row.replace("ffffffffffffffff", "10000000000000000"),
        row.replace("00000000", "000000"),
        row.replace("amount", "index"),
        format!("{row}x"),
    ] {
        assert!(from_str::<Withdrawal>(&bad).is_err(), "{bad}");
    }
}

#[test]
fn header() {
    let h = "00".repeat(32);
    let miner = "00".repeat(20);
    let bloom = "00".repeat(256);
    let row = format!(
        r#"{{"parentHash":"0x{h}","sha3Uncles":"0x{h}","miner":"0x{miner}","stateRoot":"0x{h}","transactionsRoot":"0x{h}","receiptsRoot":"0x{h}","logsBloom":"0x{bloom}","difficulty":"0x0","number":"0x1","gasLimit":"0x2","gasUsed":"0x0","timestamp":"0x3","extraData":"0x","mixHash":"0x{h}","nonce":"0x0000000000000000"}}"#
    );
    let item = from_str::<Header>(&row).unwrap();
    assert_eq!((item.number, item.gas_limit, item.timestamp), (1, 2, 3));
    assert_eq!((item.slot_number, item.base_fee_per_gas), (None, None));
    let extended = row.replace('}', r#","slotNumber":"0x5","baseFeePerGas":"0x4"}"#);
    let item = from_str::<Header>(&extended).unwrap();
    assert_eq!(
        (item.slot_number, item.base_fee_per_gas),
        (Some(5), Some(4))
    );
    for bad in [
        row.replace("miner", "beneficiary"),
        row.replace("gasLimit", "gasUsed"),
        row.replace("sha3Uncles", "ommersHash"),
        row.replace(&bloom, &h),
        row.replace("0x0000000000000000\"", "0x00\""),
        extended.replace("slotNumber", "timestamp"),
    ] {
        assert!(from_str::<Header>(&bad).is_err());
    }
}
