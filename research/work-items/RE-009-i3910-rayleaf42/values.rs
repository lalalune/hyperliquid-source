// MIT. Extend the existing writer model with equal-width scalar controls.
include!("../RE-001-node115-abci-leaf-forwarders/writers.rs");
scalar!(index, usize);
scalar!(signed, i64);

#[no_mangle]
pub fn nonzero(x: &std::num::NonZeroU64, dst: &mut Node) -> u8 {
    visit(x.get().to_le_bytes(), dst)
}

#[repr(C, align(8))]
pub struct Digest8(pub [u8; 32]);

#[no_mangle]
pub fn digest(x: &Digest8, dst: &mut Node) -> u8 {
    visit(x.0, dst)
}
