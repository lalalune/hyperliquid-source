// Compile-only roots for the two concrete JSON arrays and their shared dependencies.
#![forbid(unsafe_code)]

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod logs {
    use net_utils::tcp::{Direction, asynchronous::Key};
    use serde::{Serialize, Serializer};
    use std::hint::black_box;

    include!(env!("REPORT_KEY"));

    #[inline(never)]
    pub fn roots() {
        type Json<'a, 'b> = &'a mut serde_json::Serializer<&'b mut Vec<u8>>;
        type Traffic = Vec<(RegistryKey, f64)>;
        type Peers = Vec<(RegistryKey, u64, u64, f64)>;
        black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
        black_box(<Json as Serializer>::collect_seq::<&Traffic> as *const ());
        black_box(<Json as Serializer>::collect_seq::<&Peers> as *const ());
        black_box(itoa::Buffer::format::<u64> as *const ());
    }
}
