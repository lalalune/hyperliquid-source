// MIT. Driver for the reference-receiver ConsensusError Debug probe.
// build.sh appends this to the scratch copy of the pinned startup error
// probe. `Text` is used only by the `text` control build.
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
    std::hint::black_box(<&ConsensusError as std::fmt::Debug>::fmt as *const ());
    #[cfg(both)]
    std::hint::black_box(<ConsensusError as std::fmt::Debug>::fmt as *const ());
}

use accounts::{Broadcaster, Validator};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
