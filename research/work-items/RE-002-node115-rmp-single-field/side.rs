use serde::Serialize;
#[derive(Clone, Copy, Serialize)]
pub enum Side {
    #[serde(rename = "B")]
    Bid,
    #[serde(rename = "A")]
    Ask,
}
