use bincode_fork::*;
macro_rules! pair {
    ($name:ident, $slow:ident, $ty:ty) => {
        #[no_mangle]
        pub fn $name() -> (*const (), *const ()) {
            ($slow::<SliceReader<'static>> as *const (),
             invalid_varint_discriminant::<$ty> as *const ())
        }
    };
}
#[cfg(u32)]
pair!(probe_u32, varint_decode_u32_slow, u32);
#[cfg(u64)]
pair!(probe_u64, varint_decode_u64_slow, u64);
#[cfg(usize)]
pair!(probe_usize, varint_decode_usize_slow, usize);
