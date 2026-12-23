//! Float key with a total order by its IEEE 754 bit pattern, and the (float, 20-byte address) element of #115 0x451f270 (MIT).
#[derive(Clone, Copy)]
pub struct Fx(pub f64);
impl Fx { fn convert(self) -> u64 { let u = self.0.to_bits(); let bit = 1u64 << 63; if u & bit == 0 { u | bit } else { !u } } }
impl PartialEq for Fx { fn eq(&self, o: &Self) -> bool { self.convert() == o.convert() } }
impl Eq for Fx {}
impl PartialOrd for Fx { fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(o)) } }
impl Ord for Fx { fn cmp(&self, o: &Self) -> std::cmp::Ordering { self.convert().cmp(&o.convert()) } }
pub type Pair = (Fx, [u8; 20]);
const _: () = assert!(std::mem::size_of::<Pair>() == 32);
