#[inline(never)]
pub fn slow_paths() -> [*const (); 6] {
    [
        varint_decode_u32_slow::<SliceReader> as *const (),
        varint_decode_u64_slow::<SliceReader> as *const (),
        varint_decode_usize_slow::<SliceReader> as *const (),
        invalid_varint_discriminant::<u32> as *const (),
        invalid_varint_discriminant::<u64> as *const (),
        invalid_varint_discriminant::<usize> as *const (),
    ]
}
