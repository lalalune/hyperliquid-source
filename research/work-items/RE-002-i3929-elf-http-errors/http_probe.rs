use std::error::Error;

#[unsafe(no_mangle)]
pub fn as_dyn(e: &http::Error) -> &dyn Error {
    e
}

fn main() {
    std::hint::black_box(as_dyn as fn(&http::Error) -> &dyn Error);
}
