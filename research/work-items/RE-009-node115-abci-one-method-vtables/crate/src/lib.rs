//! Stand-in item types for the one-method vtables of RE-009-node115-abci-one-method-vtables.
//! One type per (drop, size, align) layout; only the vtable words drop, size and align are compared.
pub trait One {
    fn call(&self, out: &mut Vec<u8>);
}
#[repr(C, align(8))]
pub struct Tn_8_8(pub [u8; 8]);
impl One for Tn_8_8 { #[inline(never)] fn call(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(8) } }
#[no_mangle] pub fn dyn_n_8_8(x: &Tn_8_8) -> &dyn One { x }
#[repr(C, align(8))]
pub struct Tn_16_8(pub [u8; 16]);
impl One for Tn_16_8 { #[inline(never)] fn call(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(16) } }
#[no_mangle] pub fn dyn_n_16_8(x: &Tn_16_8) -> &dyn One { x }
#[repr(C, align(1))]
pub struct Tn_32_1(pub [u8; 32]);
impl One for Tn_32_1 { #[inline(never)] fn call(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(32) } }
#[no_mangle] pub fn dyn_n_32_1(x: &Tn_32_1) -> &dyn One { x }
