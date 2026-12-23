//! JSON entry point and boxed state visitor, based on RE-009-node115-abci-json-restore.
use boxprobe::Exchange;
use serde::{Deserialize, Deserializer};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Deserialize)]
pub struct AbciStateDe {
    pub exchange: BoxedExchange,
}

#[repr(transparent)]
pub struct BoxedExchange(pub Box<Exchange>);

impl<'de> Deserialize<'de> for BoxedExchange {
    fn deserialize<D: Deserializer<'de>>(reader: D) -> Result<Self, D::Error> {
        Exchange::deserialize(reader).map(|value| Self(Box::write(boxprobe::allocate(), value)))
    }
}

#[no_mangle]
pub fn restore(input: &str) -> serde_json::Result<AbciStateDe> {
    serde_json::from_str(input)
}

#[no_mangle]
pub fn ignore(input: &str) -> serde_json::Result<serde::de::IgnoredAny> {
    serde_json::from_str(input)
}

// Additional consumer of std::io::Error drop glue for the second copy.
// No file access is required.
#[cfg(io_context)]
mod context {
    use super::*;
    #[derive(Deserialize)]
    pub struct Event {
        pub id: u64,
        #[serde(skip)]
        pub error: Option<std::io::Error>,
    }
    type Reader<'a> = serde_json::Deserializer<serde_json::de::StrRead<'a>>;
    #[no_mangle]
    pub static SECOND: fn(&'static mut Reader<'static>) -> serde_json::Result<Event> =
        Deserialize::deserialize;
}

fn main() {
    #[cfg(io_context)]
    std::hint::black_box(context::SECOND);
    let _ = std::hint::black_box(restore(std::hint::black_box("")));
}

#[cfg(test)]
mod tests {
    use super::*;
    use boxprobe::Mode;
    use serde_json::json;

    fn value() -> String {
        let mut v = json!({"mode":"B","pad":0,"tail":[11,u64::MAX]});
        for index in 0..16 {
            v[format!("field{index}")] = json!({});
        }
        v["field0"] = json!({"5":"nested"});
        v.to_string()
    }

    #[test]
    fn map_sequence_and_unknown_values() {
        let v = value();
        for text in [
            format!("[{v}]"),
            format!(r#"{{"a":[null,{{"exchange":1}}],"exchange":{v},"z":true}}"#),
            format!(r#"{{"exch\u0061nge":{v}}}"#),
        ] {
            let ex = restore(&text).unwrap().exchange.0;
            assert!(matches!(ex.mode, Mode::B));
            assert_eq!(ex.field0[&5], "nested");
            assert_eq!(ex.tail, [11, u64::MAX]);
        }
    }

    fn error(text: &str) -> String {
        restore(text)
            .err()
            .expect("invalid input accepted")
            .to_string()
    }

    #[test]
    fn errors_and_field_boundary() {
        let v = value();
        for text in [
            "{}",
            r#"{"exchang":1}"#,
            r#"{"exchange0":2}"#,
            r#"{"Exchange":3}"#,
        ] {
            assert!(error(text).starts_with("missing field `exchange`"));
        }
        assert!(
            error("[]").starts_with("invalid length 0, expected struct AbciStateDe with 1 element")
        );
        assert!(error("null").contains("expected struct AbciStateDe"));
        let duplicate = format!(r#"{{"exchange":{v},"exchange":null}}"#);
        assert!(error(&duplicate).starts_with("duplicate field `exchange`"));
        for text in [
            format!("[{v},0]"),
            format!("[{v}"),
            format!(r#"{{"exchange":{v},"bad":[}}"#),
        ] {
            assert!(restore(&text).is_err());
        }
        for child in ["null", "{}", "[]"] {
            assert!(restore(&format!("[{child}]")).is_err());
            assert!(restore(&format!(r#"{{"exchange":{child}}}"#)).is_err());
        }
    }

    #[test]
    fn trailing_bytes() {
        let text = format!("[{}]", value());
        for byte in 0..=127u8 {
            let input = format!("{text}{}", char::from(byte));
            assert_eq!(restore(&input).is_ok(), matches!(byte, 9 | 10 | 13 | 32));
        }
        assert!(restore(&format!("{text} \t\r\n")).is_ok());
        assert!(error(&format!("{text}\u{a0}")).starts_with("trailing characters"));
    }
}
