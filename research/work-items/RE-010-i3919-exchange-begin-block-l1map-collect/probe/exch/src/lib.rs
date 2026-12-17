//! RE-010 probe (MIT) for the exchange begin-block L1Map collect 0x2cfc3e0 in node #115.
//! The source iterator is an 80-byte stand-in (the real one maps an L1Map iterator with a captured
//! reference); key [u8; 20] and value u64 are stand-ins of the same layout.
pub use base::l1x::L1Map;
pub struct Src<'a> { pub st: [u64; 9], pub cap: &'a mut u64 }
unsafe extern "Rust" { fn src_next(s: &mut [u64; 9], c: &mut u64) -> Option<([u8; 20], u64)>; }
impl<'a> Iterator for Src<'a> {
    type Item = ([u8; 20], u64);
    fn next(&mut self) -> Option<Self::Item> { unsafe { src_next(&mut self.st, self.cap) } }
}
#[unsafe(no_mangle)]
pub fn zz_collect(s: Src<'_>) -> L1Map<[u8; 20], u64> { s.collect() }
#[unsafe(no_mangle)]
pub fn zz_keep() -> fn(Vec<([u8; 20], u64)>) -> L1Map<[u8; 20], u64> { base::l1x::upstream_rows }
