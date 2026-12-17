#[path = "../../../../src/node115-evm-rpc-field-identifier-expecting/raw_custom.rs"]
pub mod custom;
use custom::{
    decode,
    syntax::{objects::raw, Message},
    Custom, Rejection,
};
use raw::visitor::{
    data::{
        body::{message::Message::Str, Failure, Input, Value::*},
        *,
    },
    MapError,
};
fn check(text: &str) -> bool {
    let Err(e) = serde_json::from_str::<serde_json::Value>(text) else {
        return false;
    };
    let pairs = [(Text(Str("$serde_json::private::RawValue")), Text(Str(text)))];
    let mut code = [0; 16];
    code[0] = 1;
    let slots = [Integer(code), Text(Str("m")), Opaque(Extra::Map(&pairs))];
    let Err(Failure::Data(Error::Map(MapError::Raw(d)))) = decode(Input::Sequence(&slots)) else {
        panic!("{text:?}")
    };
    let Rejection::Syntax(m) = d else {
        panic!("{text:?}")
    };
    assert_eq!((m.line, m.column), (e.line(), e.column()));
    assert_eq!(
        Message {
            text: &m.text,
            line: m.line,
            column: m.column
        }
        .to_string(),
        e.to_string()
    );
    true
}
fn main() {
    let mut n = 0;
    let mut buffered = 0;
    let mut custom = |s: String| {
        let other: serde_json::Error = serde_core::de::Error::custom(&s);
        let m = Custom::from_rendered(s.clone());
        assert_eq!((m.line, m.column), (other.line(), other.column()), "{s:?}");
        assert_eq!(
            Message {
                text: &m.text,
                line: m.line,
                column: m.column
            }
            .to_string(),
            other.to_string(),
            "{s:?}"
        );
        n += 1;
    };
    for head in [
        "",
        "abc",
        "é at line 1 column 2",
        " at line ",
        " at line 2 column 1 at line 0 column 0",
    ] {
        for x in [
            "",
            "0",
            "00",
            "01",
            "18446744073709551615",
            "18446744073709551616",
            "000000000000000000000000000000001",
            "+1",
            "-1",
            "β",
            "٣",
            "1 ",
        ] {
            for y in [
                "",
                "0",
                "01",
                "18446744073709551615",
                "18446744073709551616",
                "+1",
                "-2",
                "1\n",
                "1 ",
                "000000000000000000000000011",
            ] {
                custom(format!("{head} at line {x} column {y}"));
            }
        }
        for c in 0..=127u8 {
            let mut bytes = b" at line 123 column 456".to_vec();
            for i in 0..bytes.len() {
                let old = bytes[i];
                bytes[i] = c;
                custom(format!("{head}{}", std::str::from_utf8(&bytes).unwrap()));
                bytes[i] = old;
            }
        }
    }
    for pre in ["[1,", "{\"a\":", "\"β", "null ", "", "t", "1e"] {
        for c in 0..128u8 {
            let mut t = format!("\n{pre}{}", c as char);
            for _ in 0..5 {
                buffered += usize::from(check(&t));
                t = format!(
                    r#"{{"$serde_json::private::RawValue":{}}}"#,
                    serde_json::to_string(&t).unwrap()
                );
            }
        }
    }
    println!("custom {n} buffered {buffered}");
}
