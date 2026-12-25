// MIT. Keep the concrete shlex error and vendored EIP-7702 Display implementation.
use std::fmt::Display;
use std::hint::black_box;

mod decode;

fn main() {
    black_box(anyhow::Error::new::<shlex::QuoteError> as *const ());
    black_box(<decode::Eip7702DecodeError as Display>::fmt as *const ());
}
