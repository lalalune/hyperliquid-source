#[allow(dead_code)]
#[path = "../../../../src/node115-abci/src/state/restore.rs"]
mod restore;
use restore::{DecoderError, DecoderReturn};
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let kind = fields.next().unwrap();
        let [a, b, c, d] = std::array::from_fn(|_| fields.next().unwrap().parse::<u64>().unwrap());
        let raw = match kind {
            "rmp" => DecoderReturn::Rmp([a, b, c, d]),
            "other" => DecoderReturn::Other {
                status: a,
                payload: b,
            },
            _ => unreachable!(),
        };
        match raw.into_payload() {
            Ok(v) => println!("0 {v}"),
            Err(DecoderError::Rmp([w, x, y, z])) => println!("1 {w} {x} {y} {z}"),
            Err(DecoderError::Other(v)) => println!("1 {v}"),
        }
    }
}
