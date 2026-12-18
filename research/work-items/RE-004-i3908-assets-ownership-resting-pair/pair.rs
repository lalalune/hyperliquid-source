// Independently authored from #115 instruction observations. MIT.
// The three dependency implementations are external boundaries, not reconstructed here.
#[repr(C)]
pub struct Entry { pub opaque: u64, pub first: [u64; 2], pub second: [u64; 2], pub rest: [u64; 3], pub key: u64 }
#[repr(C)]
pub struct Rows { pub capacity: usize, pub entries: *const Entry, pub len: usize, pub opaque: [u64; 4], pub seed0: u64, pub seed1: u64 }
unsafe extern "Rust" {
    fn user_rows(owner: *const u8, user: *const [u8; 20]) -> *const Rows;
    fn asset_hash(seed0: u64, seed1: u64, asset: u64) -> u64;
    fn asset_probe(rows: *const Rows, hash: u64, asset: &u64) -> Option<usize>;
}
/// Valid rows/entries and side in 0..2 are preconditions, as at the observed callers.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe fn resting_pair(owner: *const u8, user: *const [u8; 20], asset: u64, side: u8) -> (u64,u64) {
    let rows = unsafe { user_rows(owner,user) };
    if rows.is_null() { return (0,0); }
    let rows = unsafe { &*rows };
    let len = rows.len;
    let index = match len {
        0 => return (0,0),
        1 => {
            if unsafe { (*rows.entries).key } != asset { return (0,0); }
            0
        },
        _ => {
            let hash = unsafe { asset_hash(rows.seed0,rows.seed1,asset) };
            let Some(index) = (unsafe { asset_probe(rows,hash,&asset) }) else { return (0,0); };
            assert!(index < len);
            if rows.entries.is_null() { return (0,0); }
            index
        }
    };
    let entry = unsafe { &*rows.entries.add(index) };
    unsafe { (*entry.first.get_unchecked(side as usize), *entry.second.get_unchecked(side as usize)) }
}
