//! Retain both sinks and the two sizes for the ThinLTO comparison.
//! Compiled only. The resulting executable is never launched.
#[path = "z_forks/bincode-fork/src/enc/write.rs"]
mod enc;
use enc::*;

fn main() {
    std::hint::black_box((
        write_signature as *const (),
        write_peer as *const (),
        write_status as *const (),
        write_ring as *const (),
        write_tree as *const (),
        write_set as *const (),
        count_tree as *const (),
        count_ring as *const (),
        count_set as *const (),
        primitive_size as *const (),
        primitive_vec as *const (),
        count as *const (),
        extend_words as *const (),
        reserve_empty as *const (),
        reserve_large as *const (),
    ));
}
