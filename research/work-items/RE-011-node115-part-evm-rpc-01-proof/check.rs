use evm_rpc::forwarder::{build_send_raw_tx_json_rpc, decode_raw_tx_hex, encode_raw_tx_hex};
use std::io::{self, BufRead};

fn main() {
    let bytes: Vec<u8> = (0..=255).collect();
    let mut lines = io::stdin().lock().lines();
    for i in 0..=bytes.len() {
        for input in [&bytes[..i], &bytes[i..]] {
            let expected = lines.next().unwrap().unwrap();
            assert_eq!(encode_raw_tx_hex(input), expected);
            assert_eq!(decode_raw_tx_hex(expected.as_bytes()).unwrap(), input);
            assert!(build_send_raw_tx_json_rpc(input)
                .contains(&format!(r#""params":["{expected}"]"#)));
        }
    }
    assert!(lines.next().is_none());
    println!("514 forwarder encode/decode/params comparisons passed");
}
