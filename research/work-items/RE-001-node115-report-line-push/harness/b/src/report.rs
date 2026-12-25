use base::Rolling;
use serde::{Serialize, Serializer};
#[derive(Clone, Copy)]
pub struct Hash(pub [u8; 32]);
impl Serialize for Hash {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = [0u8; 66];
        impl_serde::serialize::serialize_raw(&mut text, &self.0, s)
    }
}
#[derive(Serialize)]
pub struct Range { pub round: u64, pub until_block_hash: Hash }
#[derive(Serialize)]
pub struct Status { pub n: u64, pub last_block_hash: Option<Hash> }
/// (label, block, range, status, text) in the order of the node's record.
pub type Report<'a> = (&'static str, Hash, Range, &'a Option<Status>, String);
#[inline(never)]
pub fn send(to: &mut Rolling, r: &Report) -> impl Sized + use<> { to.record(r) }
