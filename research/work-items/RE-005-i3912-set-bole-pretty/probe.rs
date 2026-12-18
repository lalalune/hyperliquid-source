use node115_alt_trading_action_serialize::types;
mod vote_global {
    #[derive(Serialize)]
    pub enum Additional {
        Word(crate::vote_action::Value),
        Number(Index),
        Other {
            t: Index,
            z: crate::types::Units,
            j: crate::types::Units,
            bbb: bool,
            d: bool,
        },
        Title(Text),
        Amount(Option<DecimalString>),
    }
    use super::types::{DecimalString, Index, Text};
    use crate::types;
    use serde::Serialize;
    // INCLUDE
}

pub struct UserId(pub [u8; 20]);
impl Serialize for UserId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = [0; 42];
        write_hex(&mut text, &self.0, s)
    }
}
#[inline(never)]
fn write_hex<S: serde::Serializer>(text: &mut [u8], bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    if bytes.is_empty() {
        s.serialize_str("0x")
    } else {
        s.serialize_str(node115_alt_trading_action_serialize::hex::to_hex_raw(
            text, bytes, false,
        ))
    }
}
