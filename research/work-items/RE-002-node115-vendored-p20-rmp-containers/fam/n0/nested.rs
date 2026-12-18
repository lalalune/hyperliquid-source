use crate::wrap::*;
use serde::Serialize;

#[derive(Serialize, Default)]
pub struct Nested {
    pub coin: String,
    pub kinds: OracleKindMap<Vec<(String, String)>>,
    pub time: u64,
}
