use std::fmt::{Debug, Error, Formatter};
#[no_mangle]
pub fn render(e: &Error, f: &mut Formatter<'_>) -> std::fmt::Result {
    Debug::fmt(e, f)
}
fn main() {
    let f: &dyn Debug = std::hint::black_box(&Error);
    std::hint::black_box(f);
    std::hint::black_box(render);
}
