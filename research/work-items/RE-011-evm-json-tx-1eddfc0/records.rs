// MIT. Exercise only the independently compiled reader with synthetic inputs.
use alt_evm_decode::*;
use serde_json::from_str;

const BASE: &str =
    r#"{"nonce":"0x0","gasPrice":"0x1","gas":"0xffffffffffffffff","value":"0x0","input":"0x"}"#;

#[test]
fn legacy_boundaries() {
    let row = from_str::<TxLegacyWire>(BASE).unwrap();
    assert_eq!(row.gas_limit, u64::MAX);
    assert!(row.chain_id.is_none());
    assert!(matches!(row.to, TxKind::Create));
    assert!(from_str::<TxLegacyWire>(&BASE.replace("gas\"", "gasLimit\"")).is_ok());
    assert!(from_str::<TxLegacyWire>(&BASE.replace("0xffff", "0x10000")).is_err());
    let duplicate = BASE.replace("\"gas\":", "\"gasLimit\":\"0x0\",\"gas\":");
    assert!(from_str::<TxLegacyWire>(&duplicate)
        .err()
        .unwrap()
        .to_string()
        .contains("duplicate field"));
}

#[test]
fn typed_records() {
    let access = BASE.replace("{", r#"{"chainId":"0x1","accessList":[],"#);
    assert!(from_str::<TxEip2930Wire>(&access).is_ok());
    let fee = access.replace(
        "\"gasPrice\"",
        r#""maxPriorityFeePerGas":"0x0","maxFeePerGas""#,
    );
    assert!(from_str::<TxEip1559Wire>(&fee).is_ok());
    assert!(from_str::<TxEip4844Wire>(&fee).is_err());
    let blob = fee.replace("{", r#"{"to":"0x0000000000000000000000000000000000000000","blobVersionedHashes":[],"maxFeePerBlobGas":"0x1","#);
    assert!(from_str::<TxEip4844Wire>(&blob).is_ok());
    assert!(from_str::<TxEip4844Wire>(&blob.replace("blobVersionedHashes", "hashes")).is_err());
}

#[test]
fn signed_list() {
    let row = format!(
        r#"{{"signature":{{"r":"0x0","s":"0x0","yParity":"0x0"}},"transaction":{{"Legacy":{BASE}}}}}"#
    );
    type Rows = Vec<TransactionSignedWire>;
    assert_eq!(size_of::<TransactionSignedWire>(), 304);
    assert_eq!(from_str::<Rows>("[]").unwrap().len(), 0);
    assert_eq!(
        from_str::<Rows>(&format!("[{row},{row}]")).unwrap().len(),
        2
    );
    assert!(from_str::<Rows>(&format!("[{row},{{}}]")).is_err());
    assert!(from_str::<Rows>(&format!("[{row},")).is_err());
}

#[test]
fn authorization_width() {
    let row = r#"{"chainId":"0x1","address":"0x0000000000000000000000000000000000000000","nonce":"0x0","yParity":255,"r":"0x0","s":"0x0"}"#;
    assert_eq!(
        from_str::<SignedAuthorizationWire>(row).unwrap().y_parity,
        255
    );
    assert!(from_str::<SignedAuthorizationWire>(&row.replace("255", "256")).is_err());
}
