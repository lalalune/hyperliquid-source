use core::mem::MaybeUninit;
fn get<T: itoa::Integer>() -> fn(T, &mut T::Buffer) -> &str {
    T::write
}
macro_rules! writer {
    ($name:ident, $int:ty, $width:literal) => {
        #[no_mangle]
        pub fn $name() -> fn($int, &mut [MaybeUninit<u8>; $width]) -> &str {
            get::<$int>()
        }
    };
}
writer!(signed32, i32, 11);
writer!(signed64, i64, 20);
writer!(unsigned32, u32, 10);
writer!(unsigned64, u64, 20);
