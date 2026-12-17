#[path = "../../../../src/node115-date-time-display/src/bug_ack.rs"]
mod bug_ack;
#[allow(unused_attributes)]
#[path = "../../../../src/node115-date-time-display/src/token_stamp.rs"]
mod token_stamp;
use bug_ack::{BugAlertAck, foundation_bug_ack};
use chrono::{Datelike, NaiveDateTime, Timelike};
use serde::Deserialize;
use serde_json::Deserializer;
#[derive(Deserialize)]
#[serde(rename = "BugAlertAck")]
struct Reference {
    code_location: String,
    last_seen_before: NaiveDateTime,
}

fn check_value(v: &BugAlertAck, reference: Reference, elf: &[u8]) {
    assert_eq!(v.code_location, reference.code_location);
    assert_eq!(v.code_location.capacity(), v.code_location.len());
    let t = reference.last_seen_before;
    let flags = elf[0x46be3b + t.year().rem_euclid(400) as usize];
    let date = ((t.year() as u32) << 13) | (t.ordinal() << 4) | flags as u32;
    assert_eq!(
        v.last_seen_before.0.as_slice(),
        [date, t.num_seconds_from_midnight(), t.nanosecond()]
            .map(u32::to_le_bytes)
            .concat()
    );
}
fn main() {
    assert_eq!(size_of::<BugAlertAck>(), 40);
    assert_eq!(std::mem::offset_of!(BugAlertAck, last_seen_before), 24);
    let elf = std::fs::read("artifacts/node/115/hl-node").unwrap();
    let mut counts = [0; 3];
    let mut check = |s: &str| {
        let mut a = Deserializer::from_str(s);
        let mut b = Deserializer::from_str(s);
        match (foundation_bug_ack(&mut a), Reference::deserialize(&mut b)) {
            (Ok(v), Ok(r)) => {
                counts[0] += 1;
                check_value(&v, r, &elf);
            }
            (Err(x), Err(y)) => {
                counts[if x.is_data() { 1 } else { 2 }] += 1;
                assert_eq!(x.classify(), y.classify());
                assert_eq!(x.to_string(), y.to_string(), "{s:?}");
            }
            _ => panic!("{s:?}"),
        }
        assert_eq!(
            a.into_iter::<String>().byte_offset(),
            b.into_iter::<String>().byte_offset()
        );
    };
    for location in [
        r#""""#,
        r#""a\nb""#,
        r#""\ud83d\ude00""#,
        r#""é""#,
        "false",
        "null",
        "{}",
        "42",
    ] {
        for stamp in [
            r#""2024-02-29T23:59:60.1234567899""#,
            r#""-0001-1-1\u00540:0:0""#,
            r#""2023-2-29T0:0:0""#,
            r#""x""#,
            "[]",
            "123",
            "null",
        ] {
            let l = format!(r#""code_location":{location}"#);
            let t = format!(r#""last_seen_before":{stamp}"#);
            for s in [
                format!("[{location},{stamp}]"),
                format!("{{{l},{t}}}"),
                format!(r#"{{{t},"x":[1,{{}}],{l}}}"#),
                format!("{{{t},{t},{l}}}"),
                format!("{{{l},{l},{t}}}"),
            ] {
                for (i, _) in s.char_indices() {
                    check(&s[..i]);
                }
                check(&(s + ",tail"));
            }
        }
    }
    println!("record differential [success,data,syntax or EOF] {counts:?}");
    for (s, msg) in [
        ("{}", "missing field `code_location`"),
        (
            r#"{"code_location":""}"#,
            "missing field `last_seen_before`",
        ),
        (
            r#"{"code_location":"","code_location"}"#,
            "duplicate field `code_location`",
        ),
        (
            r#"{"last_seen_before":"2020-1-1T0:0:0","last_seen_before"}"#,
            "duplicate field `last_seen_before`",
        ),
        (
            "[]",
            "invalid length 0, expected struct BugAlertAck with 2 elements",
        ),
        (
            r#"[""]"#,
            "invalid length 1, expected struct BugAlertAck with 2 elements",
        ),
    ] {
        let e = foundation_bug_ack(&mut Deserializer::from_str(s)).unwrap_err();
        assert!(e.to_string().starts_with(msg), "{e}");
    }
    let mut reader = Deserializer::from_str(
        r#"{"last_seen_before":"2024-1-1T0:0:0","code_\u006cocation":"a\nb"},more"#,
    );
    let ack = foundation_bug_ack(&mut reader).unwrap();
    assert_eq!(ack.code_location, "a\nb");
    assert_eq!(reader.into_iter::<String>().byte_offset(), 65);
    println!("six diagnostic branches and escaped key/value cursor passed");
}
