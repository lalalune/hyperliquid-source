#![forbid(unsafe_code)]
fn main() {
    support::touch();
    if let Some(v) = std::hint::black_box(set_global::none()) {
        std::hint::black_box(set_global::clone_pxs(&v));
    }
}
