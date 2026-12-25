// MIT. Seven error forms following the #115 Option<Backtrace> probe in
// RE-002-i11389-anyhow-backtrace-drop plus the public formatting adapter.
use anyhow::Error;
use std::fmt;
use std::hint::black_box;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box((
        Error::new::<std::fmt::Error> as *const (),
        Error::new::<std::num::ParseIntError> as *const (),
        Error::new::<std::num::TryFromIntError> as *const (),
        Error::new::<std::io::Error> as *const (),
        Error::new::<std::net::AddrParseError> as *const (),
        Error::msg::<String> as *const (),
        Error::msg::<&'static str> as *const (),
        anyhow::__private::format_err as fn(fmt::Arguments<'_>) -> Error,
    ));
}

#[cfg(retain)]
#[used]
static OPTION: unsafe fn(*mut Option<std::backtrace::Backtrace>) =
    std::ptr::drop_in_place::<Option<std::backtrace::Backtrace>>;
