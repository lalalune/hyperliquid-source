// MIT. Independent candidate; no target body equality claim.
#![forbid(unsafe_code)]
use serde::{Serialize,Serializer};
pub fn to_hex_raw<'a>(v: &'a mut [u8], bytes: &[u8], skip_leading_zero: bool) -> &'a str {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    assert!(v.len() > 1 + bytes.len() * 2);
    v[0] = b'0';
    v[1] = b'x';
    let mut idx = 2;
    let first = bytes[0] >> 4;
    if first != 0 || !skip_leading_zero { v[idx] = HEX[first as usize]; idx += 1; }
    v[idx] = HEX[(bytes[0] & 0xf) as usize];
    idx += 1;
    for &b in bytes.iter().skip(1) {
        v[idx] = HEX[(b >> 4) as usize];
        v[idx + 1] = HEX[(b & 0xf) as usize];
        idx += 2;
    }
    core::str::from_utf8(&v[..idx]).unwrap()
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct H160(pub [u8; 20]);
impl Serialize for H160 {
    #[inline]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 42];
        serializer.serialize_str(to_hex_raw(&mut slice, &self.0, false))
    }
}

#[derive(Serialize)] struct Address(H160);
#[derive(Serialize)] struct SubAccount {
 #[serde(rename="n")] name:String,
 #[serde(rename="s")] sub_account_user:Address,
 #[serde(rename="m")] master:Address,
}
#[inline(never)] fn named<T:Serialize>(v:&T)->Vec<u8>{let mut out=Vec::new();v.serialize(&mut rmp_serde::Serializer::new(&mut out).with_struct_map()).unwrap();out}
#[inline(never)] fn compact<T:Serialize>(v:&T)->Vec<u8>{let mut out=Vec::new();v.serialize(&mut rmp_serde::Serializer::new(&mut out)).unwrap();out}
fn main(){let v=std::hint::black_box(vec![SubAccount{name:"hi".into(),sub_account_user:Address(H160([1;20])),master:Address(H160([2;20]))}]);std::hint::black_box((named(&v),compact(&v)));}

#[cfg(test)] mod tests {
 use super::*;
 #[test] fn subaccount_keys_and_addresses() {
 let v=SubAccount{name:"hi".into(),sub_account_user:Address(H160([1;20])),master:Address(H160([2;20]))};
 let mut expected=vec![0x83,0xa1,b'n',0xa2,b'h',b'i',0xa1,b's',0xd9,42];
 expected.extend_from_slice(format!("0x{}", "01".repeat(20)).as_bytes());
 expected.extend_from_slice(&[0xa1,b'm',0xd9,42]);
 expected.extend_from_slice(format!("0x{}", "02".repeat(20)).as_bytes());
 assert_eq!(named(&v),expected);
 let mut array=vec![0x93,0xa2,b'h',b'i',0xd9,42];
 array.extend_from_slice(format!("0x{}", "01".repeat(20)).as_bytes());
 array.extend_from_slice(&[0xd9,42]);
 array.extend_from_slice(format!("0x{}", "02".repeat(20)).as_bytes());
 assert_eq!(compact(&v),array);
 }
}
