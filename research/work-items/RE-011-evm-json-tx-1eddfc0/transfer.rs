// MIT. Synthetic data only.
use alt_evm_decode::{L1ToEvmErc20Transfer, L1ToEvmNativeTokenTransfer};
use serde_json::from_str;

#[test]
fn native_width() {
    let s = r#"{"user":"0x0000000000000000000000000000000000000000","wei":"0x0"}"#;
    assert!(from_str::<L1ToEvmNativeTokenTransfer>(s).is_ok());
    assert!(from_str::<L1ToEvmNativeTokenTransfer>(&s.replace("0x00", "0x")).is_err());
}

#[test]
fn send_option() {
    let s = r#"{"token":1,"system_address":"0x0000000000000000000000000000000000000000","contract":"0x0000000000000000000000000000000000000000","wei":"0x1","user":"0x0000000000000000000000000000000000000000","send_to_evm_data":null}"#;
    let row = from_str::<L1ToEvmErc20Transfer>(s).unwrap();
    assert!(row.send_to_evm_data.is_none());
    assert!(from_str::<L1ToEvmErc20Transfer>(&s.replace("null", "{}")).is_err());
    let duplicate = s.replace("null", r#"null,"send_to_evm_data":null"#);
    assert!(from_str::<L1ToEvmErc20Transfer>(&duplicate)
        .err()
        .unwrap()
        .to_string()
        .contains("duplicate field"));
}
