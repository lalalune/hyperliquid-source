#[repr(C)]
pub struct Order {
    pub worst: u64,
    pub effective: u64,
    pub asset: usize,
    pub lots: u64,
    pub factor: u64,
    pub owner: [u8; 20],
}

// Last and Other model the success niche and opaque 112-byte result extent.
// Only Tier and Overflow are constructed by this helper.
#[repr(u16)]
pub enum Status {
    Tier(f64) = 0x6c,
    Overflow = 0x6d,
    Last = 417,
    Other([u64; 13]) = 0,
}

unsafe extern "Rust" {
    fn tier(meta: &u64, owner: &Option<[u8; 20]>, asset: usize, factor: u64) -> u64;
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn gate(meta: &u64, row: &Order) -> Result<(), Status> {
    let (worst, overflow) = row.lots.overflowing_mul(row.worst);
    if overflow | (worst > u64::MAX / 10) {
        return Err(Status::Overflow);
    }
    let asset = row.asset;
    let factor = row.factor;
    let eff = row.effective;
    let owner = Some(row.owner);
    let (actual, overflow) = row.lots.overflowing_mul(eff);
    // The replay supplies the matching Rust signature and records this call.
    let cap = unsafe { tier(meta, &owner, asset, factor) };
    if overflow | (actual > i64::MAX as u64 - 1) | (actual > cap) {
        return Err(Status::Tier(cap as f64 / 1_000_000.));
    }
    Ok(())
}
