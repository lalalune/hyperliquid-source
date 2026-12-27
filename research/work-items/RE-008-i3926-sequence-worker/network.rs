#[repr(C)]
pub struct Network {
    pub entries: parking_lot::Mutex<key_map::Map>,
    pub profile: [u64; 4],
    pub trace: u8,
    pub opaque: [u8; 679],
    pub sample: u8,
}
pub mod key_map {
    //! A map from a 32-byte key to a u64 with the FxHasher of rustc-hash 2.1.0. Names are ours.
    use rustc_hash::FxHashMap;
    use std::hash::{Hash, Hasher};

    /// Writes its bytes once, without the length prefix of `[u8; 32]`.
    #[derive(PartialEq, Eq, Clone, Copy)]
    pub struct Key(pub [u8; 32]);

    impl Hash for Key {
        #[inline]
        fn hash<H: Hasher>(&self, state: &mut H) {
            state.write(&self.0)
        }
    }

    pub type Map = FxHashMap<Key, u64>;
}
impl Default for Network {
    fn default() -> Self {
        Self {
            entries: Default::default(),
            profile: [0; 4],
            trace: 0,
            opaque: [0; 679],
            sample: 0,
        }
    }
}
