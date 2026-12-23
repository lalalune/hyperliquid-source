include!("../RE-001-node115-abci-leaf-forwarders/writers.rs");

#[repr(C, align(8))]
pub struct Words(pub [u8; 32]);

#[no_mangle]
pub fn words(x: &Words, out: &mut Node) -> u8 {
    fixed32(&x.0, out)
}

// Only the leading pointer and length and the full layout are constrained.
#[repr(C)]
pub struct Label(pub String, pub u64);

#[no_mangle]
pub fn label(x: &Label, out: &mut Node) -> u8 {
    text(&x.0, out)
}
