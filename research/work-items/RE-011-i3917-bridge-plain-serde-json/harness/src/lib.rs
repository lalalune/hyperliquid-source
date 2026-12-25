pub mod types;
pub mod users;
use rmp_serde::Serializer;
use types::*;

/// The three writers that #115 uses for a vote: pretty JSON, to_vec_named and a serializer that owns its vector.
pub fn pretty(d: &Deposits, w: &Withdrawals) -> [Option<String>; 2] {
    [serde_json::to_string_pretty(d).ok(), serde_json::to_string_pretty(w).ok()]
}
pub fn named(d: &Deposits, w: &Withdrawals) -> [Option<Vec<u8>>; 2] {
    [rmp_serde::to_vec_named(d).ok(), rmp_serde::to_vec_named(w).ok()]
}
pub fn owned<T: serde::Serialize>(v: &T) -> Option<Vec<u8>> {
    let mut s = Serializer::new(Vec::new()).with_struct_map();
    v.serialize(&mut s).ok()?;
    Some(s.into_inner())
}
pub fn all_owned(d: &Deposits, w: &Withdrawals) -> [Option<Vec<u8>>; 2] {
    [owned(d), owned(w)]
}
