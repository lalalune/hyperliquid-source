use bridgejson::EventType;
use serde::Deserialize;
use std::hint::black_box;

#[allow(dead_code)]
#[derive(Deserialize)]
struct Id {
    b: u64,
    t: u64,
    e: EventType,
    i: u64,
    h: String,
}

fn main() {
    let buf = black_box("\"Deposit\"");
    let _ = black_box(serde_json::from_str::<Id>(buf));
    let _ = black_box(serde_json::from_str::<Vec<EventType>>(buf));
    let _ = black_box(serde_json::from_str::<EventType>(buf));
}
