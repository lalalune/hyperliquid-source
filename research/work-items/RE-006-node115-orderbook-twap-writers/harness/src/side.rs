//! Order side, written as one letter.
#[derive(Clone, Copy, serde::Serialize)]
pub enum Side {
    #[serde(rename = "B")]
    Bid,
    #[serde(rename = "A")]
    Ask,
}
