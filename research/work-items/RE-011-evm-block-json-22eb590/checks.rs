// MIT. Independent fixtures, no captured execution.
use alt_evm_decode::{EvmBlock, L1ToEvmErc20Transfer, L1ToEvmNativeTokenTransfer};
use serde_json::from_str;
use std::collections::VecDeque;

#[test]
fn optional_block() {
    assert!(from_str::<Option<EvmBlock>>("null").unwrap().is_none());
    for input in [
        "nul",
        "nullx",
        r#""Reth115""#,
        r#"{"Reth115":{}}"#,
        r#"{"Other":{}}"#,
    ] {
        assert!(from_str::<Option<EvmBlock>>(input).is_err());
    }
    let message = from_str::<EvmBlock>(r#"{"Reth115":{}}"#)
        .err()
        .unwrap()
        .to_string();
    assert!(message.contains("missing field `header`"));
}

#[test]
fn native_pair() {
    let pair = r#"["0x1","0x0000000000000000000000000000000000000000"]"#;
    assert!(from_str::<L1ToEvmNativeTokenTransfer>(pair).is_ok());
    for bad in [
        r#"["0x1"]"#,
        r#"{"wei":"0x0","wei":"0x1"}"#,
        r#"["0x1","0x00"]"#,
    ] {
        assert!(from_str::<L1ToEvmNativeTokenTransfer>(bad).is_err());
    }
}

#[test]
fn queues() {
    type Entry = L1ToEvmErc20Transfer;
    let entry = r#"{"token":1,"system_address":"0x0000000000000000000000000000000000000000","contract":"0x0000000000000000000000000000000000000000","wei":"0x1","user":"0x0000000000000000000000000000000000000000","send_to_evm_data":null}"#;
    for n in [0, 1, 5] {
        let s = format!("[{}]", vec![entry; n].join(","));
        assert_eq!(from_str::<Vec<Entry>>(&s).unwrap().len(), n);
        assert_eq!(from_str::<VecDeque<Entry>>(&s).unwrap().len(), n);
    }
    for s in [
        format!("[{entry},{{}}]"),
        format!("[{entry},"),
        format!("[{entry}]!"),
    ] {
        assert!(from_str::<Vec<Entry>>(&s).is_err());
        assert!(from_str::<VecDeque<Entry>>(&s).is_err());
    }
}
