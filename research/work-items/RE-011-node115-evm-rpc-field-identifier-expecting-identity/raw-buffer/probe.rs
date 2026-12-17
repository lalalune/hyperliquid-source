use buffer3922::decode_buffered;
use buffer3922::reader::{
    custom::syntax::objects::raw::visitor::{
        data::{
            body::{keys::Key, message::Message::Str, Failure, Input, Value::*},
            Data, Error, Extra,
        },
        MapError,
    },
    decode, Rendered,
};
use serde_core::de::Error as _;
use serde_json::{Error as JsonError, Value};
const RAW: &str = "$serde_json::private::RawValue";
fn key(byte: u8) -> Key<'static> {
    Key {
        tag: 1,
        byte,
        word: 0,
        bytes: b"",
    }
}

fn main() {
    let mut code = [0; 16];
    code[0] = 1;
    let mut counts = [0; 2];
    let mut cases: Vec<String> = [
        "",
        "nul",
        "1e309",
        "[1,]",
        "{",
        "\n\n  ]",
        "trueλ",
        "\"\\uD800\"",
        "{\"x\":0,}",
        "1e+",
        "[]x",
        "0.0x",
    ]
    .map(String::from)
    .into();
    for i in 0..128u8 {
        cases.push(format!("\n[0,{}!", i as char));
        cases.push(format!("{{\"{RAW}\":{}!", i as char));
    }
    for mut text in cases {
        for depth in 0..4 {
            let leaf = serde_json::from_str::<Value>(&text).unwrap_err();
            let expected = JsonError::custom(&leaf);
            assert!(expected.is_data());
            let raw = [(Text(Str(RAW)), Text(Str(&text))), (Unit, Unit)];
            for len in 1..=2 {
                let list = [Opaque(Extra::Map(&raw[..len]))];
                let seq = [
                    Integer(code),
                    Text(Str("m")),
                    Opaque(Extra::Map(&raw[..len])),
                ];
                let map = [
                    (key(2), Opaque(Extra::Array(&list))),
                    (key(1), Text(Str("m"))),
                    (key(0), Integer(code)),
                ];
                for body in [false, true] {
                    let input = || {
                        if body {
                            Input::Map(&map)
                        } else {
                            Input::Sequence(&seq)
                        }
                    };
                    let Failure::Data(Error::Map(MapError::Raw(old))) =
                        decode(input()).unwrap_err()
                    else {
                        panic!()
                    };
                    assert_eq!(matches!(old, Rendered::Data(_)), leaf.is_data());
                    let Failure::Data(Error::Map(MapError::Raw(Rendered::Data(new)))) =
                        decode_buffered(input()).unwrap_err()
                    else {
                        panic!("{text:?}")
                    };
                    assert_eq!((new.line, new.column), (expected.line(), expected.column()));
                    let shown = format!("{} at line {} column {}", new.text, new.line, new.column);
                    assert_eq!(shown, expected.to_string(), "{text:?}");
                    if depth == 0
                        && !body
                        && len == 1
                        && ["nul", "\n\n  ]", "trueλ"].contains(&text.as_str())
                    {
                        println!("{text:?} {shown}");
                    }
                    counts[leaf.is_data() as usize] += 1;
                }
            }
            text = format!("{{\"{RAW}\":{}}}", serde_json::to_string(&text).unwrap());
        }
    }
    let raw = [(Text(Str(RAW)), Text(Str("true"))), (Unit, Unit)];
    let test = |n| {
        let seq = [Integer(code), Text(Str("m")), Opaque(Extra::Map(&raw[..n]))];
        decode_buffered(Input::Sequence(&seq))
            .map(|v| v.data)
            .map_err(|e| matches!(e, Failure::Data(Error::Map(MapError::Trailing(2)))))
    };
    assert_eq!(test(1), Ok(Option::Some(Data::Bool(true))));
    assert_eq!(test(2), Err(true));
    println!("syntax-to-data {} data-to-data {}", counts[0], counts[1]);
}
