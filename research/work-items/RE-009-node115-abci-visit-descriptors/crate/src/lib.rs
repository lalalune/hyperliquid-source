//! Stand-in item types for the &dyn Visit descriptors of RE-009-node115-abci-visit-descriptors.
//! One type per (drop, size, align) layout; only the vtable words drop, size and align are compared.
pub trait Visit {
    fn visit(&self, out: &mut Vec<u8>);
    fn children(&self, out: &mut Vec<u8>) -> usize;
}
#[repr(C, align(1))]
pub struct Tn_0_1(pub [u8; 0]);
impl Visit for Tn_0_1 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(0) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(1); 0 }
}
#[no_mangle] pub fn dyn_n_0_1(x: &Tn_0_1) -> &dyn Visit { x }
#[repr(C, align(1))]
pub struct Tn_1_1(pub [u8; 1]);
impl Visit for Tn_1_1 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(1) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(1); 1 }
}
#[no_mangle] pub fn dyn_n_1_1(x: &Tn_1_1) -> &dyn Visit { x }
#[repr(C, align(1))]
pub struct Tn_2_1(pub [u8; 2]);
impl Visit for Tn_2_1 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(2) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(1); 2 }
}
#[no_mangle] pub fn dyn_n_2_1(x: &Tn_2_1) -> &dyn Visit { x }
#[repr(C, align(1))]
pub struct Tn_4_1(pub [u8; 4]);
impl Visit for Tn_4_1 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(4) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(1); 4 }
}
#[no_mangle] pub fn dyn_n_4_1(x: &Tn_4_1) -> &dyn Visit { x }
#[repr(C, align(4))]
pub struct Tn_4_4(pub [u8; 4]);
impl Visit for Tn_4_4 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(4) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(4); 4 }
}
#[no_mangle] pub fn dyn_n_4_4(x: &Tn_4_4) -> &dyn Visit { x }
#[repr(C, align(1))]
pub struct Tn_5_1(pub [u8; 5]);
impl Visit for Tn_5_1 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(5) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(1); 5 }
}
#[no_mangle] pub fn dyn_n_5_1(x: &Tn_5_1) -> &dyn Visit { x }
#[repr(C, align(4))]
pub struct Tn_8_4(pub [u8; 8]);
impl Visit for Tn_8_4 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(8) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(4); 8 }
}
#[no_mangle] pub fn dyn_n_8_4(x: &Tn_8_4) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Tn_8_8(pub [u8; 8]);
impl Visit for Tn_8_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(8) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 8 }
}
#[no_mangle] pub fn dyn_n_8_8(x: &Tn_8_8) -> &dyn Visit { x }
#[repr(C, align(4))]
pub struct Tn_12_4(pub [u8; 12]);
impl Visit for Tn_12_4 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(12) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(4); 12 }
}
#[no_mangle] pub fn dyn_n_12_4(x: &Tn_12_4) -> &dyn Visit { x }
#[repr(C, align(1))]
pub struct Tn_16_1(pub [u8; 16]);
impl Visit for Tn_16_1 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(16) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(1); 16 }
}
#[no_mangle] pub fn dyn_n_16_1(x: &Tn_16_1) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Tn_16_8(pub [u8; 16]);
impl Visit for Tn_16_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(16) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 16 }
}
#[no_mangle] pub fn dyn_n_16_8(x: &Tn_16_8) -> &dyn Visit { x }
#[repr(C, align(1))]
pub struct Tn_17_1(pub [u8; 17]);
impl Visit for Tn_17_1 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(17) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(1); 17 }
}
#[no_mangle] pub fn dyn_n_17_1(x: &Tn_17_1) -> &dyn Visit { x }
#[repr(C, align(1))]
pub struct Tn_20_1(pub [u8; 20]);
impl Visit for Tn_20_1 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(20) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(1); 20 }
}
#[no_mangle] pub fn dyn_n_20_1(x: &Tn_20_1) -> &dyn Visit { x }
#[repr(C, align(4))]
pub struct Tn_20_4(pub [u8; 20]);
impl Visit for Tn_20_4 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(20) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(4); 20 }
}
#[no_mangle] pub fn dyn_n_20_4(x: &Tn_20_4) -> &dyn Visit { x }
#[repr(C, align(1))]
pub struct Tn_21_1(pub [u8; 21]);
impl Visit for Tn_21_1 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(21) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(1); 21 }
}
#[no_mangle] pub fn dyn_n_21_1(x: &Tn_21_1) -> &dyn Visit { x }
#[repr(C, align(1))]
pub struct Tn_22_1(pub [u8; 22]);
impl Visit for Tn_22_1 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(22) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(1); 22 }
}
#[no_mangle] pub fn dyn_n_22_1(x: &Tn_22_1) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Tn_24_8(pub [u8; 24]);
impl Visit for Tn_24_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(24) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 24 }
}
#[no_mangle] pub fn dyn_n_24_8(x: &Tn_24_8) -> &dyn Visit { x }
#[repr(C, align(4))]
pub struct Tn_28_4(pub [u8; 28]);
impl Visit for Tn_28_4 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(28) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(4); 28 }
}
#[no_mangle] pub fn dyn_n_28_4(x: &Tn_28_4) -> &dyn Visit { x }
#[repr(C, align(1))]
pub struct Tn_32_1(pub [u8; 32]);
impl Visit for Tn_32_1 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(32) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(1); 32 }
}
#[no_mangle] pub fn dyn_n_32_1(x: &Tn_32_1) -> &dyn Visit { x }
#[repr(C, align(4))]
pub struct Tn_32_4(pub [u8; 32]);
impl Visit for Tn_32_4 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(32) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(4); 32 }
}
#[no_mangle] pub fn dyn_n_32_4(x: &Tn_32_4) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Tn_32_8(pub [u8; 32]);
impl Visit for Tn_32_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(32) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 32 }
}
#[no_mangle] pub fn dyn_n_32_8(x: &Tn_32_8) -> &dyn Visit { x }
#[repr(C, align(1))]
pub struct Tn_33_1(pub [u8; 33]);
impl Visit for Tn_33_1 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(33) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(1); 33 }
}
#[no_mangle] pub fn dyn_n_33_1(x: &Tn_33_1) -> &dyn Visit { x }
#[repr(C, align(1))]
pub struct Tn_34_1(pub [u8; 34]);
impl Visit for Tn_34_1 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(34) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(1); 34 }
}
#[no_mangle] pub fn dyn_n_34_1(x: &Tn_34_1) -> &dyn Visit { x }
#[repr(C, align(4))]
pub struct Tn_36_4(pub [u8; 36]);
impl Visit for Tn_36_4 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(36) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(4); 36 }
}
#[no_mangle] pub fn dyn_n_36_4(x: &Tn_36_4) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Tn_40_8(pub [u8; 40]);
impl Visit for Tn_40_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(40) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 40 }
}
#[no_mangle] pub fn dyn_n_40_8(x: &Tn_40_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Tn_48_8(pub [u8; 48]);
impl Visit for Tn_48_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(48) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 48 }
}
#[no_mangle] pub fn dyn_n_48_8(x: &Tn_48_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Tn_56_8(pub [u8; 56]);
impl Visit for Tn_56_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(56) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 56 }
}
#[no_mangle] pub fn dyn_n_56_8(x: &Tn_56_8) -> &dyn Visit { x }
#[repr(C, align(1))]
pub struct Tn_64_1(pub [u8; 64]);
impl Visit for Tn_64_1 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(64) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(1); 64 }
}
#[no_mangle] pub fn dyn_n_64_1(x: &Tn_64_1) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Tn_64_8(pub [u8; 64]);
impl Visit for Tn_64_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(64) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 64 }
}
#[no_mangle] pub fn dyn_n_64_8(x: &Tn_64_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Tn_72_8(pub [u8; 72]);
impl Visit for Tn_72_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(72) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 72 }
}
#[no_mangle] pub fn dyn_n_72_8(x: &Tn_72_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Tn_80_8(pub [u8; 80]);
impl Visit for Tn_80_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(80) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 80 }
}
#[no_mangle] pub fn dyn_n_80_8(x: &Tn_80_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Tn_88_8(pub [u8; 88]);
impl Visit for Tn_88_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(88) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 88 }
}
#[no_mangle] pub fn dyn_n_88_8(x: &Tn_88_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Tn_96_8(pub [u8; 96]);
impl Visit for Tn_96_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(96) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 96 }
}
#[no_mangle] pub fn dyn_n_96_8(x: &Tn_96_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Tn_104_8(pub [u8; 104]);
impl Visit for Tn_104_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(104) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 104 }
}
#[no_mangle] pub fn dyn_n_104_8(x: &Tn_104_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Tn_112_8(pub [u8; 112]);
impl Visit for Tn_112_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(112) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 112 }
}
#[no_mangle] pub fn dyn_n_112_8(x: &Tn_112_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Tn_128_8(pub [u8; 128]);
impl Visit for Tn_128_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(128) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 128 }
}
#[no_mangle] pub fn dyn_n_128_8(x: &Tn_128_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Tn_176_8(pub [u8; 176]);
impl Visit for Tn_176_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(176) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 176 }
}
#[no_mangle] pub fn dyn_n_176_8(x: &Tn_176_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Tn_200_8(pub [u8; 200]);
impl Visit for Tn_200_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(200) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 200 }
}
#[no_mangle] pub fn dyn_n_200_8(x: &Tn_200_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Tn_256_8(pub [u8; 256]);
impl Visit for Tn_256_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(0) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 256 }
}
#[no_mangle] pub fn dyn_n_256_8(x: &Tn_256_8) -> &dyn Visit { x }
#[repr(C, align(1))]
pub struct Tn_2048_1(pub [u8; 2048]);
impl Visit for Tn_2048_1 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(0) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(1); 2048 }
}
#[no_mangle] pub fn dyn_n_2048_1(x: &Tn_2048_1) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Tn_2064_8(pub [u8; 2064]);
impl Visit for Tn_2064_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(16) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 2064 }
}
#[no_mangle] pub fn dyn_n_2064_8(x: &Tn_2064_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_8_8(pub [u8; 8]);
impl Visit for Td_8_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(8) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 8 }
}
impl Drop for Td_8_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 8) } } }
#[no_mangle] pub fn dyn_d_8_8(x: &Td_8_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_24_8(pub [u8; 24]);
impl Visit for Td_24_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(24) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 24 }
}
impl Drop for Td_24_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 24) } } }
#[no_mangle] pub fn dyn_d_24_8(x: &Td_24_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_32_8(pub [u8; 32]);
impl Visit for Td_32_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(32) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 32 }
}
impl Drop for Td_32_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 32) } } }
#[no_mangle] pub fn dyn_d_32_8(x: &Td_32_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_40_8(pub [u8; 40]);
impl Visit for Td_40_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(40) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 40 }
}
impl Drop for Td_40_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 40) } } }
#[no_mangle] pub fn dyn_d_40_8(x: &Td_40_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_48_8(pub [u8; 48]);
impl Visit for Td_48_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(48) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 48 }
}
impl Drop for Td_48_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 48) } } }
#[no_mangle] pub fn dyn_d_48_8(x: &Td_48_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_56_8(pub [u8; 56]);
impl Visit for Td_56_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(56) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 56 }
}
impl Drop for Td_56_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 56) } } }
#[no_mangle] pub fn dyn_d_56_8(x: &Td_56_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_64_8(pub [u8; 64]);
impl Visit for Td_64_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(64) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 64 }
}
impl Drop for Td_64_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 64) } } }
#[no_mangle] pub fn dyn_d_64_8(x: &Td_64_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_72_8(pub [u8; 72]);
impl Visit for Td_72_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(72) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 72 }
}
impl Drop for Td_72_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 72) } } }
#[no_mangle] pub fn dyn_d_72_8(x: &Td_72_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_80_8(pub [u8; 80]);
impl Visit for Td_80_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(80) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 80 }
}
impl Drop for Td_80_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 80) } } }
#[no_mangle] pub fn dyn_d_80_8(x: &Td_80_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_88_8(pub [u8; 88]);
impl Visit for Td_88_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(88) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 88 }
}
impl Drop for Td_88_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 88) } } }
#[no_mangle] pub fn dyn_d_88_8(x: &Td_88_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_96_8(pub [u8; 96]);
impl Visit for Td_96_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(96) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 96 }
}
impl Drop for Td_96_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 96) } } }
#[no_mangle] pub fn dyn_d_96_8(x: &Td_96_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_104_8(pub [u8; 104]);
impl Visit for Td_104_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(104) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 104 }
}
impl Drop for Td_104_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 104) } } }
#[no_mangle] pub fn dyn_d_104_8(x: &Td_104_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_112_8(pub [u8; 112]);
impl Visit for Td_112_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(112) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 112 }
}
impl Drop for Td_112_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 112) } } }
#[no_mangle] pub fn dyn_d_112_8(x: &Td_112_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_120_8(pub [u8; 120]);
impl Visit for Td_120_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(120) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 120 }
}
impl Drop for Td_120_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 120) } } }
#[no_mangle] pub fn dyn_d_120_8(x: &Td_120_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_128_8(pub [u8; 128]);
impl Visit for Td_128_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(128) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 128 }
}
impl Drop for Td_128_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 128) } } }
#[no_mangle] pub fn dyn_d_128_8(x: &Td_128_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_136_8(pub [u8; 136]);
impl Visit for Td_136_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(136) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 136 }
}
impl Drop for Td_136_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 136) } } }
#[no_mangle] pub fn dyn_d_136_8(x: &Td_136_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_144_8(pub [u8; 144]);
impl Visit for Td_144_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(144) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 144 }
}
impl Drop for Td_144_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 144) } } }
#[no_mangle] pub fn dyn_d_144_8(x: &Td_144_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_152_8(pub [u8; 152]);
impl Visit for Td_152_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(152) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 152 }
}
impl Drop for Td_152_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 152) } } }
#[no_mangle] pub fn dyn_d_152_8(x: &Td_152_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_160_8(pub [u8; 160]);
impl Visit for Td_160_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(160) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 160 }
}
impl Drop for Td_160_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 160) } } }
#[no_mangle] pub fn dyn_d_160_8(x: &Td_160_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_168_8(pub [u8; 168]);
impl Visit for Td_168_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(168) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 168 }
}
impl Drop for Td_168_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 168) } } }
#[no_mangle] pub fn dyn_d_168_8(x: &Td_168_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_176_8(pub [u8; 176]);
impl Visit for Td_176_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(176) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 176 }
}
impl Drop for Td_176_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 176) } } }
#[no_mangle] pub fn dyn_d_176_8(x: &Td_176_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_184_8(pub [u8; 184]);
impl Visit for Td_184_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(184) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 184 }
}
impl Drop for Td_184_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 184) } } }
#[no_mangle] pub fn dyn_d_184_8(x: &Td_184_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_192_8(pub [u8; 192]);
impl Visit for Td_192_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(192) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 192 }
}
impl Drop for Td_192_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 192) } } }
#[no_mangle] pub fn dyn_d_192_8(x: &Td_192_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_200_8(pub [u8; 200]);
impl Visit for Td_200_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(200) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 200 }
}
impl Drop for Td_200_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 200) } } }
#[no_mangle] pub fn dyn_d_200_8(x: &Td_200_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_216_8(pub [u8; 216]);
impl Visit for Td_216_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(216) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 216 }
}
impl Drop for Td_216_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 216) } } }
#[no_mangle] pub fn dyn_d_216_8(x: &Td_216_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_224_8(pub [u8; 224]);
impl Visit for Td_224_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(224) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 224 }
}
impl Drop for Td_224_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 224) } } }
#[no_mangle] pub fn dyn_d_224_8(x: &Td_224_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_232_8(pub [u8; 232]);
impl Visit for Td_232_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(232) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 232 }
}
impl Drop for Td_232_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 232) } } }
#[no_mangle] pub fn dyn_d_232_8(x: &Td_232_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_240_8(pub [u8; 240]);
impl Visit for Td_240_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(240) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 240 }
}
impl Drop for Td_240_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 240) } } }
#[no_mangle] pub fn dyn_d_240_8(x: &Td_240_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_248_8(pub [u8; 248]);
impl Visit for Td_248_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(248) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 248 }
}
impl Drop for Td_248_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 248) } } }
#[no_mangle] pub fn dyn_d_248_8(x: &Td_248_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_272_8(pub [u8; 272]);
impl Visit for Td_272_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(16) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 272 }
}
impl Drop for Td_272_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 16) } } }
#[no_mangle] pub fn dyn_d_272_8(x: &Td_272_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_280_8(pub [u8; 280]);
impl Visit for Td_280_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(24) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 280 }
}
impl Drop for Td_280_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 24) } } }
#[no_mangle] pub fn dyn_d_280_8(x: &Td_280_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_288_8(pub [u8; 288]);
impl Visit for Td_288_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(32) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 288 }
}
impl Drop for Td_288_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 32) } } }
#[no_mangle] pub fn dyn_d_288_8(x: &Td_288_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_304_8(pub [u8; 304]);
impl Visit for Td_304_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(48) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 304 }
}
impl Drop for Td_304_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 48) } } }
#[no_mangle] pub fn dyn_d_304_8(x: &Td_304_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_328_8(pub [u8; 328]);
impl Visit for Td_328_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(72) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 328 }
}
impl Drop for Td_328_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 72) } } }
#[no_mangle] pub fn dyn_d_328_8(x: &Td_328_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_336_8(pub [u8; 336]);
impl Visit for Td_336_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(80) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 336 }
}
impl Drop for Td_336_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 80) } } }
#[no_mangle] pub fn dyn_d_336_8(x: &Td_336_8) -> &dyn Visit { x }
#[repr(C, align(16))]
pub struct Td_336_16(pub [u8; 336]);
impl Visit for Td_336_16 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(80) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(16); 336 }
}
impl Drop for Td_336_16 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 80) } } }
#[no_mangle] pub fn dyn_d_336_16(x: &Td_336_16) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_344_8(pub [u8; 344]);
impl Visit for Td_344_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(88) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 344 }
}
impl Drop for Td_344_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 88) } } }
#[no_mangle] pub fn dyn_d_344_8(x: &Td_344_8) -> &dyn Visit { x }
#[repr(C, align(16))]
pub struct Td_352_16(pub [u8; 352]);
impl Visit for Td_352_16 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(96) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(16); 352 }
}
impl Drop for Td_352_16 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 96) } } }
#[no_mangle] pub fn dyn_d_352_16(x: &Td_352_16) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_360_8(pub [u8; 360]);
impl Visit for Td_360_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(104) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 360 }
}
impl Drop for Td_360_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 104) } } }
#[no_mangle] pub fn dyn_d_360_8(x: &Td_360_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_368_8(pub [u8; 368]);
impl Visit for Td_368_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(112) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 368 }
}
impl Drop for Td_368_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 112) } } }
#[no_mangle] pub fn dyn_d_368_8(x: &Td_368_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_400_8(pub [u8; 400]);
impl Visit for Td_400_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(144) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 400 }
}
impl Drop for Td_400_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 144) } } }
#[no_mangle] pub fn dyn_d_400_8(x: &Td_400_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_432_8(pub [u8; 432]);
impl Visit for Td_432_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(176) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 432 }
}
impl Drop for Td_432_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 176) } } }
#[no_mangle] pub fn dyn_d_432_8(x: &Td_432_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_472_8(pub [u8; 472]);
impl Visit for Td_472_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(216) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 472 }
}
impl Drop for Td_472_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 216) } } }
#[no_mangle] pub fn dyn_d_472_8(x: &Td_472_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_488_8(pub [u8; 488]);
impl Visit for Td_488_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(232) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 488 }
}
impl Drop for Td_488_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 232) } } }
#[no_mangle] pub fn dyn_d_488_8(x: &Td_488_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_512_8(pub [u8; 512]);
impl Visit for Td_512_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(0) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 512 }
}
impl Drop for Td_512_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 0) } } }
#[no_mangle] pub fn dyn_d_512_8(x: &Td_512_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_864_8(pub [u8; 864]);
impl Visit for Td_864_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(96) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 864 }
}
impl Drop for Td_864_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 96) } } }
#[no_mangle] pub fn dyn_d_864_8(x: &Td_864_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_888_8(pub [u8; 888]);
impl Visit for Td_888_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(120) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 888 }
}
impl Drop for Td_888_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 120) } } }
#[no_mangle] pub fn dyn_d_888_8(x: &Td_888_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_944_8(pub [u8; 944]);
impl Visit for Td_944_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(176) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 944 }
}
impl Drop for Td_944_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 176) } } }
#[no_mangle] pub fn dyn_d_944_8(x: &Td_944_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_1296_8(pub [u8; 1296]);
impl Visit for Td_1296_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(16) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 1296 }
}
impl Drop for Td_1296_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 16) } } }
#[no_mangle] pub fn dyn_d_1296_8(x: &Td_1296_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_1520_8(pub [u8; 1520]);
impl Visit for Td_1520_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(240) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 1520 }
}
impl Drop for Td_1520_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 240) } } }
#[no_mangle] pub fn dyn_d_1520_8(x: &Td_1520_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_6976_8(pub [u8; 6976]);
impl Visit for Td_6976_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(64) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 6976 }
}
impl Drop for Td_6976_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 64) } } }
#[no_mangle] pub fn dyn_d_6976_8(x: &Td_6976_8) -> &dyn Visit { x }
#[repr(C, align(8))]
pub struct Td_9944_8(pub [u8; 9944]);
impl Visit for Td_9944_8 {
    #[inline(never)] fn visit(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(216) }
    #[inline(never)] fn children(&self, out: &mut Vec<u8>) -> usize { out.push(8); 9944 }
}
impl Drop for Td_9944_8 { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), 216) } } }
#[no_mangle] pub fn dyn_d_9944_8(x: &Td_9944_8) -> &dyn Visit { x }
