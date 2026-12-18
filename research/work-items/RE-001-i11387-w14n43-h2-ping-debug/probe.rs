// SPDX-License-Identifier: MIT
use std::fmt::{self, Debug};
#[inline(never)]
fn array8(x: &[u8;8], f: &mut fmt::Formatter<'_>) -> fmt::Result { x[..].fmt(f) }
#[no_mangle]
pub fn payload(x: &&[u8;8], f: &mut fmt::Formatter<'_>) -> fmt::Result { array8(x,f) }
#[no_mangle]
pub fn extra_reference(x: &&&[u8;8], f: &mut fmt::Formatter<'_>) -> fmt::Result { array8(x,f) }
#[no_mangle]
pub fn no_reference(x: &[u8;8], f: &mut fmt::Formatter<'_>) -> fmt::Result { array8(x,f) }
#[no_mangle]
pub fn slice_payload(x: &&[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result { x.fmt(f) }
#[inline(never)]
fn array16(x: &[u8;16], f: &mut fmt::Formatter<'_>) -> fmt::Result { x[..].fmt(f) }
#[no_mangle]
pub fn longer_payload(x: &&[u8;16], f: &mut fmt::Formatter<'_>) -> fmt::Result { array16(x,f) }
struct View<'a>(&'a [u8;8]);
impl Debug for View<'_> { fn fmt(&self,f: &mut fmt::Formatter<'_>)->fmt::Result {payload(&self.0,f)} }
#[cfg(test)] mod tests {
use super::*;
#[test] fn payload_boundaries() {
 for i in 0..8 { for byte in 0..=255 {let mut p=[0;8];p[i]=byte;assert_eq!(format!("{:?}",View(&p)),format!("{:?}",p));assert_eq!(format!("{:#?}",View(&p)),format!("{:#?}",p));}}
}
#[test] fn output_and_error() {
 let p=[0,1,9,10,15,127,128,255];assert_eq!(format!("{:?}",View(&p)),"[0, 1, 9, 10, 15, 127, 128, 255]");
 struct Fail; impl fmt::Write for Fail {fn write_str(&mut self,_:&str)->fmt::Result{Err(fmt::Error)}}
 assert!(fmt::write(&mut Fail,format_args!("{:?}",View(&p))).is_err());
}
}
