// MIT. Ask the published crate for four error constructor tables.
fn main() {
    use anyhow::Error;
    use std::hint::black_box;
    black_box(Error::msg::<String> as *const ());
    black_box(Error::new::<std::fmt::Error> as *const ());
    black_box(Error::new::<std::num::TryFromIntError> as *const ());
    black_box(Error::new::<shlex::QuoteError> as *const ());
}
