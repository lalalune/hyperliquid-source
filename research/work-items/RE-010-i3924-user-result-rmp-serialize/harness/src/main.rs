//! node #115 layout stand-ins for the per-user action result that hl-node serializes with rmp-serde 1.3.0.
//! Only the outer struct (field names user, res, field order, layout) is claimed; Inner is a stand-in.
#![allow(dead_code)]
use serde::Serialize;
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

/// 20-byte account address; serialized through serialize_newtype_struct("Address", ..).
#[derive(Serialize, Clone, Copy)]
pub struct Address(pub [u8; 20]);

/// Stand-in for the success payload: a 15-variant enum (tags 0..=14), so Err takes niche tag 15 (0xf).
#[derive(Serialize)]
pub enum Inner { V0(u64, u64, u64, u64), V1(String), V2(u64), V3, V4(Vec<u64>), V5(u32), V6(u64), V7, V8, V9, V10(u8), V11(u16), V12(u64, u64), V13(String), V14(i64) }

/// {"status": "ok" | "err", "response": ..}, 0x28 bytes, at offset 0 of UserResult.
#[derive(Serialize)]
#[serde(tag = "status", content = "response", rename_all = "lowercase")]
pub enum Response { Ok(Inner), Err(String) }

/// The serialized struct: keys "user" then "res"; rustc places res at 0 and user at 0x28.
#[derive(Serialize)]
pub struct UserResult { pub user: Option<Address>, pub res: Response }

#[inline(never)]
pub fn encode_list(v: &Vec<UserResult>) -> Vec<u8> {
    let mut s = rmp_serde::Serializer::new(Vec::new());
    v.serialize(&mut s).unwrap();
    s.into_inner()
}
#[inline(never)]
pub fn encode_list_named(v: &Vec<UserResult>) -> Vec<u8> {
    rmp_serde::to_vec_named(v).unwrap()
}
// Second users of Response::serialize for each serializer type keep it out of line, as in #115 (0x5922bd0, 0x59229a0).
#[inline(never)]
pub fn encode_response(v: &Response) -> Vec<u8> {
    let mut s = rmp_serde::Serializer::new(Vec::new());
    v.serialize(&mut s).unwrap();
    s.into_inner()
}
#[inline(never)]
pub fn encode_response_vec(v: &Response) -> Vec<u8> {
    rmp_serde::to_vec(v).unwrap()
}
fn main() {
    let n = std::env::args().count();
    let r = UserResult {
        user: if n > 2 { Some(Address([n as u8; 20])) } else { None },
        res: if n > 3 { Response::Err(String::from("x")) } else { Response::Ok(Inner::V2(n as u64)) },
    };
    let c = encode_response(&r.res).len() + encode_response_vec(&r.res).len();
    let v = vec![r];
    std::process::exit((encode_list(&v).len() + encode_list_named(&v).len() + c) as i32);
}
