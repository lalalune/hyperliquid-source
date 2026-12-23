// MIT. The two payload enums and the ordered variant list come from the
// repository's batch-9 Rust model. No ELF data enters the Rust source.
include!("payload.rs");

macro_rules! requests {
    ($($variant:ident $weight:literal,)*) => {
        #[repr(usize)]
        enum Tag { $($variant),* }

        static POINTERS: [&u8; 55] = [$(
            &concat!("InfoRequest::", stringify!($variant)).as_bytes()[0]
        ),*];
        static LENGTHS: [usize; 55] = [$(
            concat!("InfoRequest::", stringify!($variant)).len()
        ),*];

        #[no_mangle]
        pub fn info_name(request: &InfoRequest) -> (*const u8, usize) {
            let index = match request {
                $(InfoRequest::$variant { .. } => Tag::$variant),*
            } as usize;
            let length = LENGTHS[index];
            (POINTERS[index], length)
        }
    };
}

include!("variants.rs");

// Expose the address of the entire pointer array to prevent conversion
// to an i32 relative lookup. This probe is discarded at link time.
#[cfg(not(relative))]
#[no_mangle]
pub fn pointer_table() -> &'static [&'static u8; 55] {
    &POINTERS
}
