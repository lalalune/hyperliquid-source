//! How the orders of an action are grouped.
use crate::fee::Fee;
use serde::Serialize;

/// Written through a converted copy: the target builds the whole value of `p` on its stack before writing it.
#[derive(Serialize, Clone, Copy)]
#[serde(into = "Wire")]
pub enum Grouping {
    Na,
    NormalTpsl,
    PositionTpsl,
    P(Fee),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum Wire {
    Na,
    NormalTpsl,
    PositionTpsl,
    P(Fee),
}

impl From<Grouping> for Wire {
    fn from(grouping: Grouping) -> Wire {
        match grouping {
            Grouping::Na => Wire::Na,
            Grouping::NormalTpsl => Wire::NormalTpsl,
            Grouping::PositionTpsl => Wire::PositionTpsl,
            Grouping::P(fee) => Wire::P(fee),
        }
    }
}
