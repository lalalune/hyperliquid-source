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
