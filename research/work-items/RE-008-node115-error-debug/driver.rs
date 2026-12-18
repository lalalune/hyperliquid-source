// MIT. Borrow the enum from the pinned startup error probe with the
// changes in build.sh. Two RPC arms delegate directly to str.
pub struct Text(String);

impl std::fmt::Debug for Text {
    #[inline(always)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.0.as_str(), f)
    }
}

const _: () = {
    assert!(size_of::<ConsensusError>() == 72);
    assert!(align_of::<ConsensusError>() == 8);
};

fn main() {
    std::hint::black_box(<ConsensusError as std::fmt::Debug>::fmt as *const ());
}
use accounts::{Broadcaster, Validator};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
