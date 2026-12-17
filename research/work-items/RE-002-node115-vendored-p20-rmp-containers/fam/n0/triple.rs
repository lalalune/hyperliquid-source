use crate::wrap::*;
use serde::Serialize;

#[derive(Serialize, Default)]
pub struct Names {
    pub coin: String,
    pub text: OracleKindMap<String>,
    pub time: u64,
}
