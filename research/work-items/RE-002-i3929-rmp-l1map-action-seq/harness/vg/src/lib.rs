use serde::Serialize;
use std::fs::File;
use std::io::BufWriter;
use act::vote_global::VoteGlobalAction;
pub fn bw(a: &VoteGlobalAction, w: &mut BufWriter<File>) -> Result<(), rmp_serde::encode::Error> {
    a.serialize(&mut rmp_serde::Serializer::new(w).with_struct_map())
}
pub fn vv(a: &VoteGlobalAction) -> Vec<u8> {
    rmp_serde::to_vec_named(a).unwrap()
}
pub use act;
pub fn abw(a: &act::Action, w: &mut BufWriter<File>) -> Result<(), rmp_serde::encode::Error> {
    a.serialize(&mut rmp_serde::Serializer::new(w).with_struct_map())
}
pub fn avv(a: &act::Action) -> Vec<u8> {
    rmp_serde::to_vec_named(a).unwrap()
}
pub fn aown(a: &act::Action) -> Vec<u8> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    a.serialize(&mut s).unwrap();
    s.into_inner()
}
