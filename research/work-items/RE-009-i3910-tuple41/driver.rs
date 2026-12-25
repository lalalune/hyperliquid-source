// MIT. Keep type-specific error dispatch tables visible to the static comparison.
#[cfg(jem)]
#[global_allocator]
static ALLOCATOR: jem_abi::Jemalloc = jem_abi::Jemalloc;

use std::fmt::{self, Display};

#[no_mangle]
pub fn error_methods() {
    std::hint::black_box([
        anyhow::Error::msg::<String> as *const (),
        anyhow::Error::new::<std::num::TryFromIntError> as *const (),
        anyhow::Error::new::<fmt::Error> as *const (),
        anyhow::Error::new::<shlex::QuoteError> as *const (),
        <fmt::Error as fmt::Debug>::fmt as *const (),
        <String as Display>::fmt as *const (),
        <&std::io::Error as Display>::fmt as *const (),
    ]);
}
