//! RE-009 #3923. Stand-in for the validator registry of node #115 (0x36ca940). MIT.
//! Only the signature, the size of the error (112 bytes) and the tag of `Ok` (0x1a2) matter.
use std::hint::black_box;

#[repr(u16)]
pub enum Error {
    Text(String) = 0,
    Names(String, String) = 3,
    Rows(Vec<String>) = 5,
    Asset(u64, String) = 9,
    Coins(u32, Vec<(String, u64)>) = 14,
    Nested(Box<Error>) = 21,
    Range(u64, u64, String) = 33,
    Three(String, String, String) = 40,
    Words(Vec<Vec<u64>>) = 47,
    Late([u64; 4], String, Vec<String>) = 61,
    Maybe(Option<String>, Option<String>) = 77,
    MissingKey = 152,
    MissingEpoch = 155,
    Pair([u64; 10], String) = 0x1a1,
}
const _: () = assert!(size_of::<Result<Address, Error>>() == 112);

pub type Key = [u8; 32];
pub type Address = [u8; 20];
pub struct Registry(pub [u64; 11]);

impl Registry {
    #[inline(never)]
    pub fn lookup(&self, key: Key, epoch: u64) -> Result<Address, Error> {
        black_box((&self.0, &key, epoch));
        black_box(Err(Error::MissingKey))
    }
    /// The address of a signing key at an epoch; why there is none is dropped here.
    #[inline]
    pub fn address(&self, key: Key, epoch: u64) -> Option<Address> {
        self.lookup(key, epoch).ok()
    }
}
