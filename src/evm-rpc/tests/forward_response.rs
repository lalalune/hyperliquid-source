use evm_rpc::forwarder::{finish_forward_body, Response};

#[test]
fn poll_distinguishes_peer_errors_from_invalid_responses() {
    let body = r#"{"error":{"message":"peer","code":-32000,"data":[1]}}"#;
    assert_eq!(
        finish_forward_body(&format!("{body}\r\n")).unwrap(),
        Response::Error {
            tag: 1,
            category: 7,
            code: -32000,
            message: b"peer".to_vec(),
            data: Some(b"[1]".to_vec())
        }
    );
    for bad in ["", "[]", "{", "{}", &format!("{body}\x0b")] {
        assert_eq!(
            finish_forward_body(bad).unwrap(),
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
