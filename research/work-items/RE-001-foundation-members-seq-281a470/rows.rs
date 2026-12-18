use alt_state_decode::L1Map;
macro_rules! consumers {
    ($name:ident, $key:ty, $value:ty) => {
        pub mod $name {
            use super::*;
            pub type Row = ($key, $value);

            pub fn append(rows: &mut Vec<Row>, row: Row) {
                rows.push(row)
            }

            pub fn collect(rows: Vec<Row>) -> Option<L1Map<$key, $value>> {
                L1Map::from_unique_rows(rows)
            }
        }
    };
}
use serde::de::{Deserialize, Deserializer};
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Key(pub [u8; 20]);

impl<'de> Deserialize<'de> for Key {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        <[u8; 20]>::deserialize(d).map(Self)
    }
}

#[derive(serde::Deserialize)]
#[serde(rename = "MultiSigSigners", rename_all = "camelCase")]
pub struct Members {
    pub authorized_users: std::collections::BTreeSet<Key>,
    pub threshold: usize,
}
consumers!(users, Key, Members);
