// SPDX-License-Identifier: MIT
#[path="probe.rs"] mod probe;
#[path="calibration.rs"] mod arithmetic;
use probe::{Row,clone_table};
use std::{collections::BTreeMap,num::NonZeroU8};
fn row(k:u64)->Row { Row {opaque:[k,!k],deduction:k.rotate_left(31),leverage:NonZeroU8::new(if k%2==0 {1} else {255}).unwrap()} }
#[test]
fn layout_and_boundaries() {
 assert_eq!(std::mem::size_of::<Row>(),32);
 assert_eq!(std::mem::align_of::<Row>(),8);
 assert_eq!(std::mem::offset_of!(Row,opaque),0);
 assert_eq!(std::mem::offset_of!(Row,deduction),16);
 assert_eq!(std::mem::offset_of!(Row,leverage),24);
 assert!(NonZeroU8::new(0).is_none());
 for a in [0,1,u64::MAX/2,u64::MAX] {for b in [0,1,u64::MAX] {
  assert_eq!(arithmetic::calibration(&[a,b],&[b,a]),[(a as u128+b as u128) as u64;2]);
 }}
}
#[test]
fn clone_order_values_and_independence() {
 // Around the observed eleven-key node limit and beyond multiple tree levels.
 for n in [0,1,10,11,12,22,23,24,121,122,123,1024] {
  let mut original=BTreeMap::new();
  for k in (0..n).rev() { original.insert(k,row(k)); }
  original.insert(u64::MAX,row(u64::MAX));
  let copy=clone_table(&original);
  assert_eq!(copy.len(),original.len());
  for ((k,v),(ok,ov)) in copy.iter().zip(original.iter()) {
   assert_eq!(k,ok);assert_eq!(v,ov);assert_ne!(v as *const Row,ov as *const Row);
  }
  original.clear(); drop(original);
  for (k,v) in &copy { assert_eq!(*v,row(*k)); }
  let mut changed=copy;
  for v in changed.values_mut() {v.opaque[0]^=1;}
  for (k,v) in &changed {assert_ne!(*v,row(*k));}
 }
 assert!(clone_table(&BTreeMap::new()).is_empty());
}
