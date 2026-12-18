// MIT. Exercise the two writer types without running the probe.
#![forbid(unsafe_code)]
use hex::H160;
use serde::Serialize;

#[derive(Serialize)]
struct Address(H160);

#[derive(Serialize)]
pub struct SubAccount {
    #[serde(rename = "n")]
    name: String,
    #[serde(rename = "s")]
    sub_account_user: Address,
    #[serde(rename = "m")]
    master: Address,
}

pub fn named(rows: &[SubAccount]) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(rows)
}

pub fn owned(rows: &[SubAccount]) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    rows.serialize(&mut s)?;
    Ok(s.into_inner())
}

fn main() {
    std::hint::black_box((named as fn(&[_]) -> _, owned as fn(&[_]) -> _));
}
