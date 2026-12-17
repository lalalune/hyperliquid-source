#[no_mangle]
pub fn render(x: &&core::num::IntErrorKind, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    core::fmt::Debug::fmt(x, f)
}

fn main() {
    std::hint::black_box(render as *const ());
}
