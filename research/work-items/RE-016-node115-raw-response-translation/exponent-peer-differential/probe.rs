use evm_rpc::forwarder::{Response, finish_forward_body};
use node115_json_error_position::position;
use node115_raw_response_translation::{
    collect::{Halt, before_selection},
    value::Stop,
};

#[derive(Default, Debug)]
struct Counts {
    eof: usize,
    invalid: usize,
    range: usize,
    valid: usize,
    peek_differences: usize,
    lag_differences: usize,
}
fn check(body: &str, counts: &mut Counts) {
    let bytes = body.as_bytes();
    let peer = finish_forward_body(body).unwrap();
    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(value) => {
            let data = serde_json::to_vec(&value["error"]["data"]).unwrap();
            assert_eq!(
                peer,
                Response::Error {
                    tag: 1,
                    category: 7,
                    code: 42,
                    message: b"x".to_vec(),
                    data: Some(data)
                },
                "{body:?}"
            );
            counts.valid += 1;
        }
        Err(e) => {
            let Halt::Value(Stop::Syntax { code, cursor }) = before_selection(bytes).unwrap_err()
            else {
                panic!("{body:?}")
            };
            let reason = e.to_string();
            let expected = if reason.starts_with("EOF while parsing a value") {
                counts.eof += 1;
                5
            } else if reason.starts_with("invalid number") {
                counts.invalid += 1;
                13
            } else if reason.starts_with("number out of range") {
                counts.range += 1;
                14
            } else {
                panic!("{body:?} {reason}")
            };
            let coords = Some((e.line() as u64, e.column() as u64));
            assert_eq!(code, expected, "{body:?}");
            assert_eq!(position(bytes, cursor), coords, "{body:?}");
            if cursor < bytes.len() && position(bytes, cursor + 1) != coords {
                counts.peek_differences += 1;
            }
            if position(bytes, cursor - 1) != coords {
                counts.lag_differences += 1;
            }
            assert_eq!(
                peer,
                Response::Error {
                    tag: 2,
                    category: 7,
                    code: -32000,
                    message: b"Invalid transaction response.".to_vec(),
                    data: None
                }
            );
        }
    }
}
fn main() {
    for number in [
        "2",
        "-2.5",
        "18446744073709551616",
        "9.9999999999999999999999999",
    ] {
        let mut counts = Counts::default();
        for pad in ["", "\r\n", "\n\n\t", " \"é\",\r"] {
            for marker in ["e", "E+", "e-"] {
                let prefix = format!(
                    "{{\"error\":{{\"code\":42,\"message\":\"x\",\"data\":[{pad}{number}{marker}"
                );
                check(&prefix, &mut counts);
                for byte in 0..128u8 {
                    if byte.is_ascii_digit() || (marker == "e" && matches!(byte, b'+' | b'-')) {
                        continue;
                    }
                    check(&format!("{prefix}{}\n]}}}}", byte as char), &mut counts);
                }
                for tail in [
                    "é",
                    "💡",
                    "0",
                    "1",
                    "307",
                    "308",
                    "309",
                    "325",
                    "2147483647",
                    "2147483648",
                    "9999999999999999",
                ] {
                    check(&format!("{prefix}{tail}]}}}}"), &mut counts);
                }
            }
        }
        println!("{number} {counts:?}");
        assert!(counts.valid > 0 && counts.range > 0 && counts.peek_differences > 0);
        assert_eq!(
            counts.lag_differences,
            counts.eof + counts.invalid + counts.range
        );
    }
}
