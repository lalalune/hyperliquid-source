//! Expected side of the forwarded response type diagnostic.
use std::fmt::{self, Display, Formatter};

/// The response visitor's expectation at 0x174c770.
pub struct ExpectedResponse;

impl Display for ExpectedResponse {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("struct JsonRpcResponse")
    }
}

/// The diagnostic uses an erased expectation at 0x5c57950.
pub struct Expected<'a>(pub &'a dyn Display);

impl Display for Expected<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
