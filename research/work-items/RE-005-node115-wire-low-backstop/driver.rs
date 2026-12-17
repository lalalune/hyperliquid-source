use node115_alt_trading_action_deserialize::vote_global::Hip3BackstopLiquidatorMode as Mode;
use serde::Deserialize;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Deserialize)]
#[serde(tag = "type")]
pub enum Update {
    Set { m: Option<Mode> },
    Reset { m: Mode },
}
fn json(b: &[u8]) -> serde_json::Result<Update> {
    serde_json::from_slice(b)
}
fn rmp(b: &[u8]) -> Result<Update, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
fn main() {
    std::hint::black_box(json as fn(_) -> _);
    std::hint::black_box(rmp as fn(_) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn backstop_variants() {
        for (i, key) in [b'e', b'x', b'd'].into_iter().enumerate() {
            let mut j = br#"{"type":"Set","m":"e"}"#.to_vec();
            j[19] = key;
            let mut b = b"\x82\xa4type\xa3Set\xa1m\xa1".to_vec();
            b.push(key);
            for item in [json(&j).unwrap(), rmp(&b).unwrap()] {
                let Update::Set { m: Some(mode) } = item else {
                    panic!()
                };
                assert_eq!(mode as usize, i);
            }
        }
    }
    #[test]
    fn wrong_enum_and_payloads() {
        for key in ["yes", "no", "abstain", "a", "E", ""] {
            let j = format!(r#"{{"type":"Reset","m":"{key}"}}"#);
            assert!(json(j.as_bytes()).is_err());
        }
        assert!(rmp(b"\x82\xa4type\xa3Set\xa1m\xa1a").is_err());
        assert!(json(br#"{"type":"Set","m":{"x":1}}"#).is_err());
        assert!(matches!(
            json(br#"{"type":"Set","m":null}"#),
            Ok(Update::Set { m: None })
        ));
    }
}
