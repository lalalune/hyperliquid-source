// MIT. Executable check of the block reader with our own fixtures. No node code is executed.
use alt_evm_decode::EvmBlock;
use serde_json::from_str;

fn block(number: &str, gas_used: &str) -> String {
    let hash = format!("\"0x{}\"", "11".repeat(32));
    let header = format!(
        r#"{{"parentHash":{hash},"sha3Uncles":{hash},"miner":"0x{}","stateRoot":{hash},"transactionsRoot":{hash},
        "receiptsRoot":{hash},"logsBloom":"0x{}","difficulty":"0x0","number":"{number}","gasLimit":"0x10",
        "gasUsed":"{gas_used}","timestamp":"0x5","extraData":"0x","mixHash":{hash},"nonce":"0x0000000000000000"}}"#,
        "22".repeat(20),
        "00".repeat(256)
    );
    format!(r#"{{"header":{{"hash":{hash},"header":{header}}},"body":{{"transactions":[],"ommers":[],"withdrawals":null}}}}"#)
}
fn error(input: &str) -> String {
    from_str::<EvmBlock>(input).err().expect(input).to_string()
}

#[test]
fn reads_one_variant() {
    let wire = block("0x7", "0x3");
    for input in [format!(r#"{{"Reth115":{wire}}}"#), format!(" \n\t{{ \"Reth115\" : {wire} \r\n}} ")] {
        let read = from_str::<EvmBlock>(&input).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read.header.header.number, 7);
        assert_eq!(read.header.hash.get().unwrap().0, [0x11; 32]);
    }
}

#[test]
fn rejects_other_forms() {
    let wire = block("0x7", "0x3");
    for (input, part) in [
        (String::new(), "EOF while parsing a value"),
        ("  ".into(), "EOF while parsing a value"),
        ("7".into(), "expected value"),
        ("[]".into(), "expected value"),
        (r#""Reth115""#.into(), "unit variant, expected newtype variant"),
        (r#""Other""#.into(), "unknown variant"),
        (r#"{"Other":{}}"#.into(), "unknown variant"),
        (r#"{"Reth115":{}}"#.into(), "missing field `header`"),
        (format!(r#"{{"Reth115":{wire}"#), "EOF while parsing an object"),
        (format!(r#"{{"Reth115":{wire},"x":1}}"#), "expected value"),
    ] {
        let text = error(&input);
        assert!(text.contains(part), "{input}: {text}");
    }
}

#[test]
fn reports_failed_conversion() {
    // The stand-in conversion refuses a block that used more gas than its limit.
    let text = error(&format!(r#"{{"Reth115":{}}}"#, block("0x7", "0x11")));
    assert!(text.contains("Amounts"), "{text}");
}
