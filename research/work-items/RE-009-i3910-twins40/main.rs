#![forbid(unsafe_code)]
mod display;
fn main() {
    std::hint::black_box(display::DISPLAY);
}
