use evm_rpc::{
    EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, parse_json,
};
use global_constants::ChainName;

#[test]
fn parse_str_enforces_rfc8259_escapes_surrogates_and_linear_utf8() {
    // 1. `\u+XXX` is invalid under RFC 8259 (4HEXDIG only, no leading sign).
    assert!(parse_json(r#""\u+041""#).is_err());
    let mut srv = EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(16, 16, 10.0, 10.0),
    );
    let (_, reply) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":1,"method":"\u+065th_chainId"}"#,
    );
    assert!(
        reply.contains("-32700"),
        "signed \\u escape must fail with -32700 Parse error, got: {reply}"
    );

    // 2. Valid UTF-16 surrogate pairs decode to their scalar value; lone/unpaired surrogates fail.
    assert_eq!(
        parse_json(r#""\uD83D\uDE00""#),
        Ok(JsonVal::Str("\u{1F600}".to_string()))
    );
    assert!(parse_json(r#""\uD83D""#).is_err());
    assert!(parse_json(r#""\uDE00""#).is_err());
    assert!(parse_json(r#""\uD83D\u0041""#).is_err());
    assert!(parse_json(r#""\uD83D\u+DE0""#).is_err());

    // 3. Large multi-byte UTF-8 string parses cleanly in linear time.
    let multibyte = "é".repeat(50_000);
    let quoted = format!(r#""{multibyte}""#);
    assert_eq!(parse_json(&quoted), Ok(JsonVal::Str(multibyte)));
}
