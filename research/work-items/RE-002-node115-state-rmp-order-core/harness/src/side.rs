// Side of an order, written as one letter.
#[derive(Ser, Clone, Copy, PartialEq)] pub enum Side { #[serde(rename = "B")] Bid, #[serde(rename = "A")] Ask }
