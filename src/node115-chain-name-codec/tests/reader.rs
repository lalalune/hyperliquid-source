use node115_chain_name_codec::{ChainName, JsonChain};

#[test]
fn position_uses_raw_bytes_and_is_filled_only_once() {
    let first = JsonChain::from("éa").with_reader_position("\r\n  \"é\\u0061\"".as_bytes());
    let JsonChain::Error(error) = first.with_reader_position(b"ignored") else {
        panic!("unexpected success");
    };
    assert_eq!((error.line, error.column), (2, 12));
    assert!(error.message.contains("éa"));
    assert_eq!(
        JsonChain::from("Local").with_reader_position(b"\"Local\""),
        JsonChain::Name(ChainName::Local)
    );
}

#[test]
fn map_key_cursor_distinguishes_peek_from_consumption() {
    use node115_chain_name_codec::{read_plain_chain_key, JsonKeyError};
    let key = read_plain_chain_key(b"{\n \"Testnet\" \t: 99", 1).unwrap();
    assert_eq!(key.result, Ok(ChainName::Testnet));
    assert_eq!(key.cursor, 15);
    let bad = read_plain_chain_key(b"\"Local\"\n ?", 0).unwrap();
    assert_eq!(bad.cursor, 9);
    assert_eq!(
        bad.result,
        Err(JsonKeyError::Syntax {
            code: 6,
            line: 2,
            column: 2
        })
    );
    let control = read_plain_chain_key(b"\"Lo\ncal\"", 0).unwrap();
    assert_eq!(control.cursor, 4);
    assert_eq!(
        control.result,
        Err(JsonKeyError::Syntax {
            code: 16,
            line: 2,
            column: 0
        })
    );
    assert!(read_plain_chain_key(br#""Loc\u0061l":"#, 0).is_none());
    assert!(read_plain_chain_key(b"\"\xff\":", 0).is_none());
    assert!(read_plain_chain_key(b"", 1).is_none());
}
