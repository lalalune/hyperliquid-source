//! Layout stand-in for the boxed state that node 115 reads as AbciStateDe.exchange (0x27a8 bytes, align 8).
//! It lives in its own crate, as the exchange state does in node 115; only its size matters to the bodies compared.
use serde::de::{self, Deserialize, Deserializer, SeqAccess, Visitor};
use std::fmt;
/// 0x27a8 bytes: node 115 allocates the boxed value with mov edi, 0x27a8 (0x1b450f1).
pub struct Exchange {
    pub k: Option<u32>,
    pub a: [u64; 1268],
}
struct ExchangeVisitor;
impl<'de> Visitor<'de> for ExchangeVisitor {
    type Value = Exchange;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("struct Exchange")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<Exchange, A::Error> {
        let k = s.next_element::<Option<u32>>()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
        let mut a = [0u64; 1268];
        for x in a.iter_mut() {
            *x = s.next_element::<u64>()?.unwrap_or(0);
        }
        Ok(Exchange { k, a })
    }
}
impl<'de> Deserialize<'de> for Exchange {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Exchange, D::Error> {
        d.deserialize_struct("Exchange", &["k", "a"], ExchangeVisitor)
    }
}
