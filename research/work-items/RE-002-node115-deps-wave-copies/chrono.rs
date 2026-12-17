#![forbid(unsafe_code)]
#[path = "src/node115-base/src/liner_date.rs"]
mod liner_date;
fn main() {
    std::hint::black_box(<liner_date::Day as std::fmt::Display>::fmt as *const ());
    std::hint::black_box(<liner_date::Hour as std::fmt::Display>::fmt as *const ());
}
