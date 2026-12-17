//! Post-match insertion for the two node #115 dictionary widths.
use node115_lz4_dictionary_kernel::{large_bucket, small_bucket};

/// Ordered failure edges between the match counter and the dictionary store.
/// These describe the local block even for synthetic counter results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedError {
    EndUnderflow,
    LoadEndOverflow,
    OutsideSource,
    AbsoluteOverflow,
}

fn seed_word<const N: usize>(
    source: &[u8],
    match_end: usize,
    origin: u64,
) -> Result<([u8; N], u64), SeedError> {
    let start = match_end.checked_sub(2).ok_or(SeedError::EndUnderflow)?;
    let limit = start.checked_add(N).ok_or(SeedError::LoadEndOverflow)?;
    let bytes = source.get(start..limit).ok_or(SeedError::OutsideSource)?;
    let absolute = origin
        .checked_add(start as u64)
        .ok_or(SeedError::AbsoluteOverflow)?;
    Ok((bytes.try_into().unwrap(), absolute))
}

/// Insert the post-match word before token emission, returning its bucket.
/// Unlike a search probe, this store neither reads nor judges the old cell.
pub fn small_reseed(
    table: &mut [u16; 4096],
    source: &[u8],
    match_end: usize,
    origin: u64,
) -> Result<usize, SeedError> {
    let (word, absolute) = seed_word(source, match_end, origin)?;
    let bucket = small_bucket(word);
    table[bucket] = absolute as u16;
    Ok(bucket)
}

/// As for [`small_reseed`], with an eight-byte load and a low-32-bit store.
pub fn large_reseed(
    table: &mut [u32; 4096],
    source: &[u8],
    match_end: usize,
    origin: u64,
) -> Result<usize, SeedError> {
    let (word, absolute) = seed_word(source, match_end, origin)?;
    let bucket = large_bucket(word);
    table[bucket] = absolute as u32;
    Ok(bucket)
}
