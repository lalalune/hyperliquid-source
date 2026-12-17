#[allow(dead_code)]
#[path = "../../../../src/node115-abci/src/state/restore.rs"]
mod restore;
use restore::{DecoderDiagnostics, DecoderError};
use std::cell::Cell;
thread_local! {static HEADER:Cell<[u64;3]>=const {Cell::new([0;3])};}
struct Trace;
impl DecoderDiagnostics for Trace {
    type Error = u64;
    fn detail(error: &DecoderError) -> String {
        match error {
            DecoderError::Rmp(_) => "rmp-detail".into(),
            DecoderError::Other(8192) => "other-detail".into(),
            _ => unreachable!(),
        }
    }
    fn wrap(message: String) -> u64 {
        print!("{message}|");
        55
    }
    fn other_header(handle: u64) -> [u64; 3] {
        assert_eq!(handle, 8192);
        HEADER.get()
    }
    fn drop_nested(_: &DecoderError) {
        print!("nested|")
    }
    fn release(handle: u64, size: u64) {
        print!("free {handle} {size}|")
    }
}
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let kind = fields.next().unwrap();
        let [a, b, c] = std::array::from_fn(|_| fields.next().unwrap().parse::<u64>().unwrap());
        HEADER.set([a, b, c]);
        let error = match kind {
            "rmp" => DecoderError::Rmp([a, b, c, 42]),
            "other" => DecoderError::Other(8192),
            _ => unreachable!(),
        };
        let result = error.convert::<Trace>("checkpoint");
        println!("{result}");
    }
}
