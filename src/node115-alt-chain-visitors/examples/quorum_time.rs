//! Static comparison harness for the JSON reader at #115 VA 0x1f29bc0.
use chrono::NaiveDateTime;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct MakeQuorumState {
    t: NaiveDateTime,
}

fn main() {
    let parse = |input: &[u8]| serde_json::from_slice::<MakeQuorumState>(input);
    let object = parse(br#"{"t":"2024-02-29T23:59:59.999999999"}"#).unwrap();
    let array = parse(br#"["2024-02-29T23:59:59.999999999"]"#).unwrap();
    assert_eq!(object.t, array.t);
    println!("object = array = {:?}", object.t);
    for (input, reason) in [
        (r#"{}"#, "missing field"),
        (r#"{"t":"2024-02-29T00:00:00","t":0}"#, "duplicate field"),
        (r#"{"t":0}"#, "invalid type"),
        (r#"{"t":"2023-02-29T00:00:00"}"#, "input is out of range"),
        (r#"["2024-02-29T00:00:00Z"]"#, "trailing input"),
    ] {
        let error = parse(input.as_bytes()).unwrap_err().to_string();
        println!("{input} -> {error}");
        assert!(error.contains(reason));
    }
}
