use crate::wrap::*;
use serde::Serialize;

#[derive(Serialize, Default)]
pub struct Many {
    pub pxs: UnvalidatedCollection<Vec<(String, String)>>,
    pub n: u64,
}
