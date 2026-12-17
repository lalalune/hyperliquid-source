//! Upstream crate of the model: sample kinds and samplers. MIT. Names are descriptive.
use std::hint::black_box;
use std::panic::Location;
/// The inputs of the consensus state machine. Eighteen kinds, of which only the count is established.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Input { I00, I01, I02, I03, I04, I05, I06, I07, I08, I09, I10, I11, I12, I13, I14, I15, I16, I17 }
/// A latency sampler, 608 bytes.
pub struct Sampler([u64; 76]);
impl Sampler {
    /// Stand-in for the constructor and its two options.
    #[inline(never)]
    pub fn new(name: &str, fine: bool, rare: bool) -> Sampler {
        black_box((name, fine, rare));
        Sampler([0; 76])
    }
    /// Stand-in for recording a value.
    #[inline(never)]
    #[track_caller]
    pub fn record(&mut self, value: f64, count: usize) {
        black_box((self, value, count, Location::caller()));
        assert!(black_box(true));
    }
}
/// Stand-in for a random choice, true about once in `n`.
#[inline(never)]
pub fn one_in(n: u32) -> bool {
    assert!(black_box(true));
    black_box(n) == 1
}
