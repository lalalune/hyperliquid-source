// MIT. Source regression controls for the recovered two-field ID schema.
// No captured node execution or differential acceptance claim.
use serde::Deserialize;
#[derive(Debug, Deserialize, PartialEq)]
struct DelayedActionId { height: u64, tx_index: usize }
fn decode(s: &str) -> Result<DelayedActionId, serde_json::Error> { serde_json::from_str(s) }
#[test]
fn map_sequence_order_and_boundaries() {
    assert_eq!(usize::BITS,64);
    for height in [0,1,u32::MAX as u64,u64::MAX] {
        for tx_index in [0,1,u32::MAX as usize,usize::MAX] {
            let want=DelayedActionId {height,tx_index};
            assert_eq!(decode(&format!("[{height},{tx_index}]")).unwrap(),want);
            assert_eq!(decode(&format!("{{\"tx_index\":{tx_index},\"height\":{height}}}")).unwrap(),want);
        }
    }
    assert_eq!(decode(r#"{"height":1,"tx_\u0069ndex":2,"ignored":[null,{},[1]],"ignored":false}"#).unwrap(),DelayedActionId {height:1,tx_index:2});
}
#[test]
fn missing_duplicate_and_sequence_lengths() {
    for input in ["{}",r#"{"tx_index":1}"#] {
        assert!(decode(input).unwrap_err().to_string().starts_with("missing field `height`"));
    }
    assert!(decode(r#"{"height":1}"#).unwrap_err().to_string().starts_with("missing field `tx_index`"));
    for field in ["height","tx_index"] {
        let text=format!("{{\"height\":1,\"tx_index\":2,\"{field}\":null}}");
        assert!(decode(&text).unwrap_err().to_string().starts_with(&format!("duplicate field `{field}`")));
    }
    for text in ["[]","[1]","[1,2,3]", "null","true", "42",r#""id""#] { assert!(decode(text).is_err(),"{text}"); }
}
#[test]
fn numeric_and_truncation_controls() {
    for bad in ["-1","18446744073709551616","1.5","1e0","null","true",r#""1""#] {
        assert!(decode(&format!("[{bad},0]")).is_err(),"height {bad}");
        assert!(decode(&format!("[0,{bad}]")).is_err(),"tx_index {bad}");
    }
    for good in ["[0,0]",r#"{"height":0,"tx_index":0}"#] {
        for end in 0..good.len() { assert!(decode(&good[..end]).is_err()); }
    }
}
