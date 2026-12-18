// Reuse the MIT map and allocator stand-ins from the preceding vote collector.
#[path = "../../../../RE-010-i3919-exchange-l1map-try-collect-outlined/probe/base/src/lib.rs"]
pub mod shared;
pub use shared::l1x;
#[derive(Clone)]
pub struct Tier(pub u64, pub u8);
pub fn copy_tiers(values: &[Tier]) -> Vec<Tier> {
    values.to_vec()
}
#[derive(Clone)]
pub struct Word(pub u64);
pub fn copy_words(values: &[Word]) -> Vec<Word> {
    values.to_vec()
}
