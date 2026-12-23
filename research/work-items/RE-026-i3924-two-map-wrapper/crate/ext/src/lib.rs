pub mod l1_map;
pub use l1_map::L1Map;

/// u16-tagged error; Ok of a 32-byte payload takes niche tag 0x1a2.
#[repr(u16)]
pub enum Error {
    Unknown = 0,
    Bytes([u8; 30]) = 1,
    Words([u64; 13]) = 2,
    Other(String) = 417,
}

pub struct Spec(pub u64);
pub struct Ctx(pub [u64; 4]);

/// Parser of one 16-byte-valued map (opaque here).
#[inline(never)]
pub fn parse(spec: &Spec, ctx: &Ctx) -> Result<L1Map<u64, [u64; 2]>, Error> {
    if spec.0 == ctx.0[0] { return Err(Error::Unknown); }
    let mut m = L1Map::new();
    m.insert(spec.0, [ctx.0[1]; 2]);
    Ok(m)
}
