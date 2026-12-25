
use serde::{Serialize, Serializer};
use tiny_keccak::{Hasher, Keccak};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct U256(pub [u64; 4]);

impl From<u64> for U256 {
    fn from(value: u64) -> Self {
        let mut ret = [0; 4];
        ret[0] = value;
        U256(ret)
    }
}
impl Serialize for U256 {
    fn serialize<S: Serializer>(&self, se: S) -> Result<S::Ok, S::Error> {
        se.serialize_bytes(&self.0[0].to_be_bytes())
    }
}

pub fn keccak256<S: AsRef<[u8]>>(bytes: S) -> [u8; 32] {
    let mut output = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(bytes.as_ref());
    hasher.finalize(&mut output);
    output
}
