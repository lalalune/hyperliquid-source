//! States behind the profiled lock; stand-ins for size and niche.
/// Optional 0x28-byte state.
pub type State = Option<Loaded>;
#[derive(Clone, Copy)]
pub struct Loaded {
    pub first: std::num::NonZeroU64,
    pub rest: [u64; 4],
}
