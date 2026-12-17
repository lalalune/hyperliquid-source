#![forbid(unsafe_code)]
mod classifier;
pub mod dispatch;
#[repr(u64)]
pub enum Vote {
    First([u64; 29]),
    Last = 133,
}
pub type Tag = dispatch::Action<[u32; 58], Vote>;
pub type Multi = dispatch::Nested<[u32; 58], Vote>;
#[inline(never)]
pub fn classify(a: &Tag) -> bool {
    a.reduction_flag() != 0
}
