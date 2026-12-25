//! Stand-in for the error enum of the state code: 0x70 bytes, 16-byte alignment, a 16-bit tag at +0.
#[repr(u16)]
pub enum L1Error {
    Words([u128; 6]) = 0,
    Text(String) = 1,
    Texts(Vec<String>) = 2,
    Pair(Box<[u64; 8]>, String) = 3,
    Named { name: String, values: Vec<Vec<u64>> } = 4,
    Any(Box<dyn std::any::Any>) = 5,
    Guarded(Guarded) = 6,
    Class = 0x185,
    NoDex = 0x156,
    /// The text of the failed step.
    Step(String) = 0x17d,
    Limited = 0x186,
    Outcome(base::Status) = 0x193,
    Last = 0x1a1,
}
const _: [(); 0x70] = [(); std::mem::size_of::<L1Error>()];

/// A payload whose drop may write to it: LLVM must not treat the argument of the drop glue as read-only,
/// because the node's drop glue sits in another codegen unit and callers know nothing about it.
pub struct Guarded(pub u64);
impl Drop for Guarded {
    #[inline(never)]
    fn drop(&mut self) { std::hint::black_box(&mut self.0); }
}
impl std::fmt::Debug for L1Error {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("L1Error") }
}
impl std::fmt::Display for L1Error {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str(std::hint::black_box("error")) }
}
/// A refusal of an outcome action becomes the error of the action through `?`.
impl From<base::Status> for L1Error { #[inline] fn from(status: base::Status) -> Self { L1Error::Outcome(status) } }
