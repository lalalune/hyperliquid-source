//! A second record with a list of signatures, in a module (and codegen unit) of its own, like the
//! multi-signature action 0x4d92560 of the node.
use crate::record::Row;
use serde::Serialize;
use std::hint::black_box;

#[derive(Serialize)]
pub struct Action {
    signatures: Vec<Row>,
    payload: String,
}

pub struct Mark;

impl crate::weight::Weight for Mark {
    #[inline(never)]
    fn weigh(x: u64) {
        crate::weight::many!(x; 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9);
    }
}

impl Mark {
    /// A caller of the list writer in this unit, as the multi-signature action is one in the node.
    #[inline(never)]
    pub fn list(
        serializer: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter<'_>>,
        rows: &Vec<Row>,
    ) -> serde_json::Result<()> {
        serde::Serializer::collect_seq(serializer, rows)
    }
}
