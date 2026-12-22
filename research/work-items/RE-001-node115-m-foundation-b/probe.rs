#[path = "../../../src/node115-base/src/limited_display.rs"]
mod limited;
fn main() {
    let x = limited::LimitedDisplay(std::hint::black_box(42u64));
    std::hint::black_box(format!("{x:?}"));
}
