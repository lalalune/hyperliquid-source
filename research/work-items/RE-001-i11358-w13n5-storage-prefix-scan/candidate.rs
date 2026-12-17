// SPDX-License-Identifier: MIT
// Independent byte projection of #115 0x3d4a1f0. No RocksDB or target execution.
use std::io::{self, BufRead};
#[derive(Debug, PartialEq, Eq)]
pub enum Admission {
    Stop,
    Skip,
    Row { field20: [u8; 20], limbs: [u64; 4] },
}
#[inline(never)]
pub fn admit(base: &[u8], query: &[u8], key: Option<&[u8]>, valid: [bool; 3], value_present: bool) -> Admission {
    if !valid[0] || !valid[1] { return Admission::Stop; }
    let Some(key) = key else { return Admission::Stop; };
    let mut prefix = base.to_vec();
    prefix.extend_from_slice(query);
    if !key.starts_with(&prefix) { return Admission::Stop; }
    if key.len() < base.len() || key.len() != base.len().wrapping_add(52) { return Admission::Skip; }
    if !valid[2] || !value_present { return Admission::Skip; }
    let tail = &key[base.len()..];
    let field20 = tail[..20].try_into().unwrap();
    let mut limbs = [0; 4];
    for (i, limb) in limbs.iter_mut().enumerate() {
        let start = 20 + (3-i)*8;
        *limb = u64::from_be_bytes(tail[start..start+8].try_into().unwrap());
    }
    Admission::Row { field20, limbs }
}
// The caller supplies a cursor already positioned by seek(base || query).
// Decoder results are intentionally opaque: the native loop appends them without
// inspecting their discriminant. This also retains an Err returned by a decoder.
pub fn collect<T>(base: &[u8], query: &[u8], rows: &[(Option<Vec<u8>>, Option<Vec<u8>>, [bool;3])], decode: impl Fn(&[u8])->T) -> Vec<([u8;20], [u64;4], T)> {
    let mut out = Vec::new();
    for (key, value, valid) in rows {
        match admit(base, query, key.as_deref(), *valid, value.is_some()) {
            Admission::Stop => break,
            Admission::Skip => continue,
            Admission::Row { field20, limbs } => out.push((field20, limbs, decode(value.as_deref().unwrap()))),
        }
    }
    out
}
fn unhex(s: &str) -> Vec<u8> {
    if s == "-" { return vec![]; }
    assert!(s.len()%2==0);
    (0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).unwrap()).collect()
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line=line.unwrap(); let s:Vec<_>=line.split_whitespace().collect();
        let base=unhex(s[0]); let query=unhex(s[1]);
        let key=if s[2]=="null" {None} else {Some(unhex(s[2]))};
        let flags=s[3].as_bytes();
        match admit(&base,&query,key.as_deref(),[flags[0]==b'1',flags[1]==b'1',flags[2]==b'1'],s[4]=="1") {
            Admission::Stop=>println!("stop"), Admission::Skip=>println!("skip"),
            Admission::Row{field20,limbs}=>{
                print!("row ");for b in field20 {print!("{b:02x}");}
                for v in limbs {print!(" {v:016x}");}println!();
            }
        }
    }
}
#[test]
fn loop_retains_decoder_errors_and_stops() {
    let base=b"S"; let good=[base.as_slice(),&[1;52]].concat();
    let rows=vec![
        (Some(vec![b'S',2]),Some(vec![9]),[true;3]),
        (Some(good.clone()),Some(vec![]),[true;3]),
        (Some(good.clone()),Some(vec![7]),[true;3]),
        (Some(vec![b'T']),Some(vec![7]),[true;3]),
        (Some(good),Some(vec![8]),[true;3]),
    ];
    let out=collect(base,&[],&rows,|v|v.first().copied().ok_or("synthetic decoder error"));
    assert_eq!(out.len(),2);assert_eq!(out[0].2,Err("synthetic decoder error"));assert_eq!(out[1].2,Ok(7));
}
