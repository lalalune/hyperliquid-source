//! Internal perp asset index (dex * 10_000 + position) to the u32 id that the API and the error texts use.

/// Main dex assets keep their index, HIP-3 assets are shifted by 100_000, and an index that would reach the
/// 100_000_000 range gives u32::MAX. The node has this code inlined in many callers (compare with 9_999, then with
/// 99_899_999), always with the addition out of line, hence the cold function.
pub fn wire_asset(asset: usize) -> u32 {
    if asset / 10_000 == 0 {
        asset as u32
    } else if asset > 99_899_999 {
        u32::MAX
    } else {
        hip3(asset)
    }
}

#[cold]
fn hip3(asset: usize) -> u32 {
    asset as u32 + 100_000
}
