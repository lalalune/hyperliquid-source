//! Test representative enum layouts inside independently tracked JSON maps and sequences.
#![allow(dead_code)]
use serde::Deserialize;
use std::collections::BTreeMap;
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[derive(Deserialize)]
#[repr(u8)]
enum One {
    A(String),
}

#[derive(Deserialize)]
#[repr(u8)]
enum Many {
    A(String),
    B,
    C,
    D,
    E,
    F,
    G,
    H,
    I,
    J,
    K,
    L,
    M,
    N,
    O,
    P,
    Q,
    R,
    S,
    T,
    U,
    V,
}

#[derive(Deserialize)]
#[repr(u8)]
enum Few {
    A(String),
    B,
    C,
    D,
    E,
    F,
}

#[inline(never)]
fn parse<'de, T: Deserialize<'de>>(
    input: &'de [u8],
) -> Result<T, serde_path_to_error::Error<serde_json::Error>> {
    serde_path_to_error::deserialize(&mut serde_json::Deserializer::from_slice(input))
}
fn main() {
    let s = std::hint::black_box(b"{}");
    let _ = std::hint::black_box(parse::<BTreeMap<String, One>>(s));
    let _ = std::hint::black_box(parse::<BTreeMap<String, Many>>(s));
    let _ = std::hint::black_box(parse::<Vec<Many>>(s));
    let _ = std::hint::black_box(parse::<BTreeMap<String, Few>>(s));
    let _ = std::hint::black_box(parse::<Vec<Few>>(s));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn maps() {
        let value = parse::<BTreeMap<String, One>>(br#"{"id":{"A":"slot"}}"#).unwrap();
        assert!(matches!(&value["id"],One::A(x) if x=="slot"));
        let value = parse::<BTreeMap<String, Many>>(br#"{"key":"V"}"#).unwrap();
        assert!(matches!(&value["key"], Many::V));
        assert!(parse::<BTreeMap<String, Many>>(br#"{"key" "V"}"#).is_err());
        assert!(parse::<BTreeMap<String, Many>>(br#"{"key":"#).is_err());
        let Some(error) = parse::<BTreeMap<String, One>>(br#"{"id":{"A":false}}"#).err() else {
            panic!()
        };
        assert_eq!(error.path().to_string(), "id.A");
    }
    #[test]
    fn sequences() {
        assert!(parse::<Vec<Many>>(b"[]").unwrap().is_empty());
        let value = parse::<Vec<Many>>(br#"["B", "V", {"A":"test"}]"#).unwrap();
        assert!(matches!(value.as_slice(),[Many::B,Many::V,Many::A(x)] if x=="test"));
        assert!(parse::<Vec<Many>>(b"[").is_err());
        assert!(parse::<Vec<Many>>(br#"["B","V",]"#).is_err());
        let Some(error) = parse::<Vec<Few>>(br#"["B","V"]"#).err() else {
            panic!()
        };
        assert_eq!(error.path().to_string(), "[1]");
    }
}
