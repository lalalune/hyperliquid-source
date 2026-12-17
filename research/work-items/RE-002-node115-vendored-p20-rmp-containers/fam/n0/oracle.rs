use crate::wrap::*;
use serde::Serialize;

#[derive(Serialize, Default)]
pub struct Oracle {
    pub dex: String,
    pub pxs: Vec<SetGlobalOracleKindMap>,
    pub time: u64,
}
