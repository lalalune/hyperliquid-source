use expected_stamp::expected;
use std::fmt::{Error, Write};

struct Reject;
impl Write for Reject {
    fn write_str(&mut self, _: &str) -> Result<(), Error> {
        Err(Error)
    }
}

fn main() {
    let expectation = std::hint::black_box(expected());
    assert_eq!(
        expectation.to_string().as_bytes(),
        std::fs::read(std::env::args().nth(1).unwrap()).unwrap()
    );
    assert!(write!(Reject, "{}", expectation).is_err());
    println!("dynamic Expected display and failed writer passed");
}
