// Oracle prices per kind, as written into state snapshots.
use super::*;
use crate::qty::Px;
use serde::Deserialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Perp(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DateTime {
    pub date: std::num::NonZeroI32,
    pub secs: u32,
    pub nanos: u32,
}
impl DateTime {
    fn is_epoch(&self) -> bool {
        self.date.get() == 0xf6401a && self.secs == 0 && self.nanos == 0
    }
    fn epoch() -> Self {
        Self {
            date: std::num::NonZeroI32::new(0xf6401a).unwrap(),
            secs: 0,
            nanos: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OraclePx {
    #[serde(default = "DateTime::epoch", skip_serializing_if = "DateTime::is_epoch")]
    pub u: DateTime,
    pub p: Px,
    pub d: Px,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleKindMap<T>(pub [T; 3]);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OraclePxs {
    pub pxs2: Vec<OracleKindMap<OraclePx>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleUpdates {
    pub u: OracleKindMap<Vec<(Perp, Px)>>,
    pub l: u8,
}

pub fn exercise(b: &[u8]) {
    if let Ok(v) = rmp_serde::from_slice::<(OraclePxs, OracleUpdates)>(b) {
        ser(&v);
        ser(&v.0);
        ser(&v.1);
        ser(&Some(v.0));
    }
}
