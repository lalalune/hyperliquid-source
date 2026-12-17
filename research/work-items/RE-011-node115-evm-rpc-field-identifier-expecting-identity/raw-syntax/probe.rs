#[path = "../../../../src/node115-evm-rpc-field-identifier-expecting/raw_syntax.rs"]
pub mod syntax;
use raw::visitor::{
    data::{
        body::{message::Message::Str, Failure, Input, Value::*},
        *,
    },
    MapError,
};
use syntax::objects::{decode_detailed, raw};
fn check(text: &str) -> bool {
    let Err(e) = serde_json::from_str::<serde_json::Value>(text) else {
        return false;
    };
    let pairs = [(Text(Str("$serde_json::private::RawValue")), Text(Str(text)))];
    let mut code = [0; 16];
    code[0] = 1;
    let slots = [Integer(code), Text(Str("m")), Opaque(Extra::Map(&pairs))];
    let Err(Failure::Data(Error::Map(MapError::Raw(d)))) = decode_detailed(Input::Sequence(&slots))
    else {
        panic!("{text:?}")
    };
    let message = d.syntax_message().unwrap();
    assert_eq!(message.to_string(), e.to_string(), "{text:?}");
    assert_eq!((message.line, message.column), (e.line(), e.column()));
    true
}
fn main() {
    for i in 0..=255 {
        println!("{i} {}", syntax::syntax_text(i).unwrap_or(""));
    }
    let mut count = 0;
    for pre in [
        "",
        "[",
        "[1",
        "[1,",
        "{",
        "{\"a\"",
        "{\"a\":",
        "{\"a\":1",
        "{\"a\":1,",
        "\"α",
        "\"\\",
        "1e",
        "-",
        "0.",
        "tr",
        "false\n",
    ] {
        for x in 0..128u8 {
            for y in 0..128u8 {
                let text = format!("\n {pre}{}{}", x as char, y as char);
                count += usize::from(check(&text));
            }
        }
    }
    for text in [
        "[".repeat(128),
        "1e309".into(),
        "\"\\ud800x".into(),
        "\"\\udfff".into(),
        "\n".repeat(1000),
        " ".repeat(65536),
    ] {
        let mut t = text;
        for _ in 0..4 {
            assert!(check(&t));
            count += 1;
            t = format!(
                r#"{{"$serde_json::private::RawValue":{}}}"#,
                serde_json::to_string(&t).unwrap()
            );
        }
    }
    println!("buffered syntax errors {count}");
}
