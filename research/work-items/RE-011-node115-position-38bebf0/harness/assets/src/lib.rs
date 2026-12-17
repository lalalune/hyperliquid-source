//! Stand-in for the crate that owns the perp asset check (drop glue copy 0x46ec470).
use up::Ch;
pub fn has_asset(chs: &[Ch], n: u64) -> bool {
    match chlist::get_ch(chs, (n / 10000) as usize) {
        Ok(c) => ((n % 10000) as usize) < c.assets.len(),
        Err(_) => false,
    }
}

/// Second owner of this crate drop glue copy, so the copy stays a shared out-of-line function.
#[inline(never)]
pub fn discard(e: up::E) { drop(e) }
