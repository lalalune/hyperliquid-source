// SPDX-License-Identifier: MIT
pub mod at_3ffdde0 {
    use super::*;
    /// #115 names the struct and the keys. The value type of the stream is a parameter: the reader keeps a separate
    /// unwind block for the optional value although nothing is left to drop there.
    #[cfg(not(feature = "plain"))]
    #[derive(Deserialize)]
    pub struct MedianStreamTracker<V> {
        pub v: Read<InlineMap<[u64; 5]>, 0x3c73440>,
        pub m: Option<V>,
        pub b: New<at_40a1400::BucketGuard>,
    }
    #[cfg(feature = "plain")]
    #[derive(Deserialize)]
    pub struct MedianStreamTracker {
        pub v: Read<InlineMap<[u64; 5]>, 0x3c73440>,
        pub m: Option<Read<NonZeroValue, 0x4519120>>,
        pub b: New<at_40a1400::BucketGuard>,
    }
    #[cfg(not(feature = "plain"))]
    pub type Tracker = MedianStreamTracker<Read<NonZeroValue, 0x4519120>>;
    #[cfg(feature = "plain")]
    pub type Tracker = MedianStreamTracker;
}
