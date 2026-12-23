// Keep the rlib's exported trait coercion reachable in the ThinLTO link.
#[no_mangle]
pub fn retain() -> fn(&alloy_primitives::Bytes) -> &dyn label::Leaf {
    label::label
}
