use serde::Deserialize;
use std::hint::black_box;

#[derive(Deserialize)]
enum BookSide {
    #[serde(rename = "B", alias = "Bid")]
    Bid,
    #[serde(rename = "A", alias = "Ask")]
    Ask,
}

#[derive(Deserialize)]
enum VoteSide {
    D,
    U,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct Receipt {
    x: BookSide,
    y: VoteSide,
    z: bool,
    a: BookSide,
    b: VoteSide,
    c: bool,
    i: BookSide,
    j: VoteSide,
    k: bool,
}

fn main() {
    let _ = black_box(serde_json::from_str::<Receipt>(black_box("")));
}
