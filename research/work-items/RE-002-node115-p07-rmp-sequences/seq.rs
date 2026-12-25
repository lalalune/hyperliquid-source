//! Map fields of the node state written as rmp-serde sequences of pairs (vendored-crates part p07).
use super::*;
/// Spot deploy state: canonical deployer of each token name (field name from its registered writer 0x293c6a0).
#[derive(Ser)] pub struct CanonicalDeployers { pub token_name_to_canonical_deployer: L1Map<trackers::TokenName, User> }
/// A 20-byte hash written as hexadecimal by impl-serde.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct H20(pub [u8; 20]);
impl Serialize for H20 { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { let mut text = [0; 2 + 2 * 20]; impl_serde::serialize::serialize_raw(&mut text, &self.0, s) } }
/// The map key: a serde newtype over the hash, used only here.
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct B20(pub H20);
/// The vote key: a global action, ordered only so that it can key the vote map (the order is not observed here).
#[derive(PartialEq)] pub struct GlobalKey(pub votes::VoteGlobalAction);
impl Eq for GlobalKey {}
impl PartialOrd for GlobalKey { fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(o)) } }
impl Ord for GlobalKey { fn cmp(&self, _: &Self) -> std::cmp::Ordering { std::cmp::Ordering::Equal } }
impl Serialize for GlobalKey { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.serialize(s) } }
/// Votes on global actions: per action, the validators (vks, written elsewhere) and the 20-byte hashes (hvs) that voted.
#[derive(Ser)] pub struct GlobalActionVotes { pub vs: UniqueKeyState<GlobalKey, Validator, B20, ()> }
pub fn run() { all::<CanonicalDeployers>(); all::<GlobalActionVotes>(); }
