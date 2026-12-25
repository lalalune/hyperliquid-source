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
pub type Report = (&'static str, Hash, Range, Option<Status>);
#[inline(never)]
pub fn send(to: &mut Rolling, r: &Report) -> impl Sized + use<> { to.record(r) }
#[inline(never)]
pub fn other_uses(r: &Range, s: &Status) -> (Option<String>, Option<String>) {
    (serde_json::to_string(r).ok(), serde_json::to_string(s).ok())
}
