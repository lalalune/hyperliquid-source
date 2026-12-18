use serde::Deserialize;
use types::{Reader, UsdcNtlScaleSerde};
fn main() {
    types::keep();
    std::hint::black_box(UsdcNtlScaleSerde::deserialize::<&'static mut Reader> as fn(_) -> _);
}
