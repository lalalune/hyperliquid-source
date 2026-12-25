#[path = "../../../../src/node115-raw-response-translation/expected.rs"]
mod expected;
use expected::{Expected, ExpectedResponse};
use std::fmt::{Display, Write};
use std::hint::black_box;

struct Reject;
impl Write for Reject {
    fn write_str(&mut self, _: &str) -> std::fmt::Result {
        Err(std::fmt::Error)
    }
}

fn main() {
    let visitor = black_box(&ExpectedResponse as &dyn Display);
    let erased = Expected(visitor);
    let formatter = black_box(&erased as &dyn Display);
    assert_eq!(formatter.to_string(), "struct JsonRpcResponse");
    assert!(write!(&mut Reject, "{formatter}").is_err());
    assert_eq!(Expected(&"another type").to_string(), "another type");
    println!("response, failing sink, alternative expectation passed");
}
