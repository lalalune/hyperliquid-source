use crate::wrap::*;
use serde::Serialize;

#[derive(Serialize, Default)]
pub struct Bbo {
    pub coin: String,
    pub text: SideMap<String>,
    pub time: u64,
}
