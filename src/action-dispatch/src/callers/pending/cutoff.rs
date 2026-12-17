//! Contiguous queue search at 0x3d5c5d0. The row payload is never read.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct Key(pub i32, pub u32, pub u32);

#[derive(Debug)]
#[repr(C)]
pub struct Bucket<T> {
    pub due: Key,
    pub rows: Vec<T>,
}

/// Number of strictly earlier buckets. Equal timestamps stay pending.
#[inline]
pub fn before<T>(buckets: &[Bucket<T>], cutoff: &Key) -> usize {
    buckets.partition_point(|bucket| bucket.due < *cutoff)
}
