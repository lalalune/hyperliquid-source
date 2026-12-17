//! Standalone Serde build for the #115 JsonRpcError code field.
//! The caller keeps the result local and the string path shares invalid_type.
#![forbid(unsafe_code)]
use serde::__private229::de::{Content, ContentRefDeserializer};
use serde::Deserialize;

#[inline(never)]
fn decode(content: &Content<'_>) -> Result<i32, serde_json::Error> {
    i32::deserialize(ContentRefDeserializer::new(content))
}
pub fn read(content: &Content<'_>) -> Result<i64, serde_json::Error> {
    decode(content).map(i64::from)
}
pub fn message(content: &Content<'_>) -> Result<String, serde_json::Error> {
    String::deserialize(ContentRefDeserializer::new(content))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Content::*;

    #[test]
    fn code_boundaries() {
        for (input, expected) in [
            (U8(255), 255),
            (U16(65535), 65535),
            (U32(2147483647), 2147483647),
            (U64(2147483647), 2147483647),
            (I8(-128), -128),
            (I16(-32768), -32768),
            (I32(i32::MIN), -2147483648),
            (I64(-2147483648), -2147483648),
        ] {
            assert_eq!(read(&input).unwrap(), expected);
        }
        for input in [
            U32(2147483648),
            U64(u64::MAX),
            I64(-2147483649),
            I64(2147483648),
        ] {
            let error = read(&input).unwrap_err().to_string();
            assert!(error.starts_with("invalid value: integer"));
            assert!(error.ends_with("expected i32"));
        }
        assert_eq!(
            read(&Unit).unwrap_err().to_string(),
            "invalid type: null, expected i32"
        );
    }
}
