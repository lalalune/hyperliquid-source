//! Clean-room model of the JSON serializer of a fill liquidation record at node #115 0x514c7b0 (MIT).
//! Type and field names other than the JSON keys are stand-ins. The value serializers are simplified:
//! only their call sites in the record serializer are compared.
use serde::{ser::SerializeMap, Serialize, Serializer};
use std::hint::black_box;
const HEX: &[u8; 16] = b"0123456789abcdef";

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct User(pub [u8; 20]);
impl Serialize for User {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = String::from("0x");
        for b in self.0 {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 15) as usize] as char);
        }
        s.serialize_str(&out)
    }
}
/// A price written as a decimal string.
#[derive(Clone, Copy, Default)]
pub struct Px(pub f64);
impl Serialize for Px {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0.to_string())
    }
}
#[derive(Clone, Copy, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum LiquidationMethod {
    #[default]
    Market,
    Backstop,
}

/// Field order in the source decides the key order; rustc places mark_px at +0, the user at +8, method at +0x1d.
#[derive(Clone, Copy, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiquidationInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub liquidated_user: Option<User>,
    pub mark_px: Px,
    pub method: LiquidationMethod,
}

#[inline(never)]
pub fn entry<T: Serialize>(writer: &mut serde_json::Serializer<&mut Vec<u8>>, key: &str, v: &T) -> serde_json::Result<()> {
    let mut m = Serializer::serialize_map(writer, None)?;
    m.serialize_entry(key, v)?;
    SerializeMap::end(m)
}

fn main() {
    let mut buf = Vec::new();
    let w = &mut serde_json::Serializer::new(&mut buf);
    entry(w, black_box("liquidation"), black_box(&Some(LiquidationInfo::default()))).unwrap();
    entry(w, black_box("liquidatedUser"), black_box(&Option::<User>::None)).unwrap();
    entry(w, black_box("markPx"), black_box(&Px(1.0))).unwrap();
    entry(w, black_box("method"), black_box(&LiquidationMethod::Market)).unwrap();
    black_box(buf);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_node() {
        assert_eq!(std::mem::size_of::<LiquidationInfo>(), 0x20);
        assert_eq!(std::mem::offset_of!(LiquidationInfo, mark_px), 0);
        assert_eq!(std::mem::offset_of!(LiquidationInfo, liquidated_user), 8);
        assert_eq!(std::mem::offset_of!(LiquidationInfo, method), 0x1d);
    }

    #[test]
    fn json_keys_and_skip() {
        let a = LiquidationInfo { liquidated_user: None, mark_px: Px(1.5), method: LiquidationMethod::Backstop };
        assert_eq!(serde_json::to_string(&a).unwrap(), r#"{"markPx":"1.5","method":"backstop"}"#);
        let b = LiquidationInfo { liquidated_user: Some(User([0xab; 20])), ..a };
        let s = serde_json::to_string(&b).unwrap();
        assert!(s.starts_with(r#"{"liquidatedUser":"0xabab"#));
        assert!(s.ends_with(r#","markPx":"1.5","method":"backstop"}"#));
    }
}
