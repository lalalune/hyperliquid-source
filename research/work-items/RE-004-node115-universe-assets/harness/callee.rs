//! Types of another crate. Names are guesses.
use std::marker::PhantomData;

/// Metadata of one asset of a dex. Only its size matters here: it is not 8 bytes.
pub struct AssetInfo(pub [u64; 5]);

/// One perp dex: 0x510 bytes. Its assets are numbered from `id * 10_000`.
#[repr(C)]
pub struct Dex {
    pub assets: Vec<AssetInfo>,
    between: [u64; 7],
    /// +0x50
    pub id: u64,
    rest: [u64; 0x510 / 8 - 11],
}
const _: () = assert!(size_of::<Dex>() == 0x510 && std::mem::offset_of!(Dex, id) == 0x50);

impl Dex {
    pub fn new(id: u64, assets: usize) -> Self {
        Self { assets: (0..assets).map(|_| AssetInfo([0; 5])).collect(), between: [0; 7], id, rest: [0; 0x510 / 8 - 11] }
    }
    pub fn numbers(&self) -> impl Iterator<Item = u64> + '_ {
        (0..self.assets.len() as u64).map(|i| self.id * 10_000 + i)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asset {
    Perp(u64),
    Spot(u64),
}

/// All dexs and all spot pairs. `K` is a stand-in: the node's own type parameter is not known.
pub struct Universe<K> {
    pub dexs: Vec<Dex>,
    pub spots: Vec<u64>,
    pub kind: PhantomData<K>,
}
