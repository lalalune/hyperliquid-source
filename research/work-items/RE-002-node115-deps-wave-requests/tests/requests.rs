//! Behavior read from the target: grouping limit, byte strings and request variants.
use deps_requests::{info::NodeInfoRequest, Action};

fn read(text: &str) -> Result<Action, String> {
    serde_json::from_str(text).map_err(|e| e.to_string())
}

#[test]
fn priority_rate_limit() {
    let order = |p: u32| read(&format!(r#"{{"type":"order","orders":[],"grouping":{{"p":{p}}}}}"#));
    assert!(order(100_000_000).is_ok());
    assert_eq!(order(100_000_001).err().unwrap(), "182 3");
}

#[test]
fn raw_transaction_bytes() {
    let tx = |data: &str| match read(&format!(r#"{{"type":"evmRawTx","data":{data}}}"#)) {
        #[cfg(not(feature = "shared"))]
        Ok(Action::EvmRawTx(a)) => Ok(a.data.0 .0.to_vec()),
        #[cfg(feature = "shared")]
        Ok(Action::EvmRawTx(a)) => Ok(a.data.0 .0 .0.to_vec()),
        Ok(_) => panic!("variant"),
        Err(e) => Err(e),
    };
    assert_eq!(tx(r#""0x01ff""#).unwrap(), [1, 255]);
    assert_eq!(tx("[1,255]").unwrap(), [1, 255]);
    assert!(tx(r#""0x1""#).unwrap_err().contains("a valid hex string"));
}

#[test]
fn request_fields_are_required() {
    let user = "0x0000000000000000000000000000000000000001";
    let read = |t: String| serde_json::from_str::<NodeInfoRequest>(&t).map_err(|e| e.to_string());
    assert!(read(format!(r#"{{"type":"userFees","user":"{user}"}}"#)).is_ok());
    assert_eq!(read(r#"{"type":"userFees"}"#.into()).err().unwrap(), "missing field `user`");
}
