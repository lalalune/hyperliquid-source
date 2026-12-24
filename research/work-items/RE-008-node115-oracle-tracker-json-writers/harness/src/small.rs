//! Value types of a small module: its codegen unit is merged with the one of the serde_json writers.
use super::types::L1Map;
use serde::{Serialize, Serializer};
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReferenceOracleKeyN {
    #[serde(rename = "s")] Special(super::types::SpecialRefOracleKey),
    #[serde(rename = "p")] Perp(super::types::N64, super::types::OracleKind),
}
/// Payload with a separate writer that can fail: only size and alignment are meant.
pub struct Track<const N: usize>(pub [u64; N]);
impl<const N: usize> Serialize for Track<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.0[0] == 0 { return Err(serde::ser::Error::custom("no price")); }
        self.0.as_slice().serialize(s)
    }
}
/// The tracker of the dex keys: a map and three words, written by a function of its own.
pub struct KeyTracker(pub L1Map<u64, u64>, pub [u64; 3]);
impl Serialize for KeyTracker {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.1[0] == 0 { return Err(serde::ser::Error::custom("no key")); }
        self.1.as_slice().serialize(s)
    }
}
/// Oracle tracker record: three maps and the key tracker.
#[derive(Serialize)]
pub struct OracleTracker {
    pub ktm: L1Map<ReferenceOracleKeyN, Track<7>>, pub utl: L1Map<ReferenceOracleKeyN, Track<2>>, pub roc: KeyTracker,
    #[serde(skip_serializing_if = "L1Map::is_empty")] pub pxdg: L1Map<ReferenceOracleKeyN, Track<4>>,
}
