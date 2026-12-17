// MIT. Independent name-selection probe; payload schema is not reconstructed.
use serde::Deserialize;
#[derive(Debug, PartialEq, Deserialize)]
pub enum Name { Evm, Broadcaster }
#[inline(never)]
pub fn decode(s: &str) -> Result<Name, serde_json::Error> { serde_json::from_str(s) }
#[derive(Deserialize)] #[serde(untagged)] pub enum Untagged { A(Name), B(u64) }
#[derive(Deserialize)] #[serde(tag="type")] pub enum Tagged { A { x: Name } }
#[inline(never)] pub fn decode_more(s: &str,b: &[u8]) {
 let _=std::hint::black_box(serde_json::from_slice::<Name>(b));
 let _=std::hint::black_box(serde_json::from_str::<Tagged>(s));
 let _=std::hint::black_box(serde_json::from_str::<Untagged>(s));
 let _=std::hint::black_box(serde_json::from_slice::<Tagged>(b));
 let _=std::hint::black_box(serde_json::from_slice::<Untagged>(b));
}

// These fixtures isolate name selection using unit payloads. They are not a
// reconstruction of the broadcaster's EVM/address payload validation.
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn both_names_escaped_and_whitespace() {
        for (name,expected) in [("Evm",Name::Evm),("Broadcaster",Name::Broadcaster)] {
            for ws in ["", " ", "\t", "\r", "\n", " \n\r\t"] {
                let input=format!("{{{ws}\"{name}\"{ws}:null}}");
                assert_eq!(decode(&input).unwrap(),expected);
            }
        }
        assert_eq!(decode(r#"{"\u0045vm":null}"#).unwrap(),Name::Evm);
        assert_eq!(decode(r#"{"Broad\u0063aster":null}"#).unwrap(),Name::Broadcaster);
    }
    #[test]
    fn spelling_length_and_case_controls() {
        for name in ["Evm","Broadcaster"] {
            for end in 0..name.len() {
                assert!(decode(&format!("{{\"{}\":null}}",&name[..end])).unwrap_err().to_string().starts_with("unknown variant"));
            }
            for n in 0..name.len() {
                let mut changed=name.as_bytes().to_vec(); changed[n]=b'X';
                let input=format!("{{\"{}\":null}}",String::from_utf8(changed).unwrap());
                assert!(decode(&input).unwrap_err().to_string().starts_with("unknown variant"));
            }
        }
        for name in ["evm","EVM","broadcaster","BroadcasterX","Evm "] {
            assert!(decode(&format!("{{\"{name}\":null}}")).is_err());
        }
    }
    #[test]
    fn error_precedence_and_colon_boundary() {
        for input in [r#"{"unknown"}"#,r#"{"unknown""#] {
            assert!(decode(input).unwrap_err().to_string().starts_with("unknown variant"));
        }
        assert!(decode(r#"{"Evm"}"#).unwrap_err().to_string().starts_with("expected `:`"));
        assert!(decode(r#"{"Evm""#).unwrap_err().is_eof());
        assert!(decode("{}").unwrap_err().to_string().starts_with("expected value"));
        assert!(decode("{null}").unwrap_err().to_string().starts_with("key must be a string"));
        assert!(decode("{\u{b}\"Evm\":null}").is_err());
        assert!(decode("{\"Evm\"\u{c}:null}").is_err());
        for good in [r#"{"Evm":null}"#,r#"{"Broadcaster":null}"#] {
            for end in 0..good.len() { assert!(decode(&good[..end]).is_err()); }
        }
    }
}
