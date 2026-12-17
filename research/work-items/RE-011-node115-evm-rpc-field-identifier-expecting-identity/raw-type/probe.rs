use typed3922::{
    custom::syntax::{
        objects::raw::visitor::data::{
            body::{keys::Key, message::Message::Str, Input, Value::*},
            Data, Extra,
        },
        Message,
    },
    decode, Rendered,
};
const KEY: &str = "$serde_json::private::RawValue";
fn key(byte: u8) -> Key<'static> {
    Key {
        tag: 1,
        byte,
        word: 0,
        bytes: b"",
    }
}
fn check(text: &str) -> bool {
    let expected = serde_json::from_str::<serde_json::Value>(text).unwrap_err();
    let raw = [(Text(Str(KEY)), Text(Str(text)))];
    let mut code = [0; 16];
    code[0] = 1;
    let seq = [Integer(code), Text(Str("m")), Opaque(Extra::Map(&raw))];
    let map = [
        (key(2), Opaque(Extra::Map(&raw))),
        (key(1), Text(Str("m"))),
        (key(0), Integer(code)),
    ];
    for input in [Input::Map(&map), Input::Sequence(&seq)] {
        use typed3922::custom::syntax::objects::raw::visitor::{
            data::{body::Failure, Error},
            MapError,
        };
        let Failure::Data(Error::Map(MapError::Raw(error))) = decode(input).unwrap_err() else {
            panic!("{text:?}")
        };
        let m = match &error {
            Rendered::Data(m) if expected.is_data() => Message {
                text: &m.text,
                line: m.line,
                column: m.column,
            },
            Rendered::Syntax(m) if !expected.is_data() => Message {
                text: m.text,
                line: m.line,
                column: m.column,
            },
            _ => panic!("{text:?} {expected}"),
        };
        assert_eq!(
            (m.line, m.column),
            (expected.line(), expected.column()),
            "{text:?}"
        );
        let rendered = Message {
            text: &m.text,
            line: m.line,
            column: m.column,
        }
        .to_string();
        assert_eq!(rendered, expected.to_string(), "{text:?}");
    }
    expected.is_data()
}
fn main() {
    let mut counts = [0; 2];
    let mut tokens: Vec<String> = [
        "null",
        "true",
        "false",
        "[",
        "{",
        "0",
        "-0",
        "-1",
        "18446744073709551615",
        "18446744073709551616",
        "-9223372036854775808",
        "-9223372036854775809",
        "1e309",
        "1e",
        "nul",
        "truE",
        "-",
        "01",
        "",
    ]
    .map(String::from)
    .into();
    for exponent in -330..=310 {
        for stem in ["1", "-1.25", "4.9406564584124654", "1.7976931348623157"] {
            tokens.push(format!("{stem}e{exponent}"));
        }
    }
    for token in tokens {
        for prefix in ["", "\n\r\n ", " \t"] {
            let mut text = format!("{{\"{KEY}\":{prefix}{token}}}");
            for depth in 0..=4 {
                if depth == 0 && prefix.is_empty() && (!token.contains('e') || token.len() <= 3) {
                    println!(
                        "{token:?} {}",
                        serde_json::from_str::<serde_json::Value>(&text).unwrap_err()
                    );
                }
                counts[check(&text) as usize] += 2;
                text = format!("{{\"{KEY}\":{}}}", serde_json::to_string(&text).unwrap());
            }
        }
    }
    let raw = [(Text(Str(KEY)), Text(Str("true")))];
    let mut code = [0; 16];
    code[0] = 1;
    let seq = [Integer(code), Text(Str("m")), Opaque(Extra::Map(&raw))];
    assert_eq!(
        decode(Input::Sequence(&seq)).unwrap().data,
        Option::Some(Data::Bool(true))
    );
    assert!(matches!(
        decode(Input::Other),
        Err(typed3922::custom::syntax::objects::raw::visitor::data::body::Failure::InvalidType)
    ));
    println!("syntax {} data {}", counts[0], counts[1]);
}
