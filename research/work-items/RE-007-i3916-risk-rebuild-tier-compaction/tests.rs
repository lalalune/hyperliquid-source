// SPDX-License-Identifier: MIT
#[path="candidate.rs"] mod candidate;
use candidate::{Row,compact};
fn check(keys:&[u64]) {
 let mut rows:Vec<Row>=keys.iter().enumerate().map(|(i,&bound)|Row{bound,payload:[i as u64,!(i as u64),(i as u64).wrapping_mul(0x102030405060708),u64::MAX-(i as u64)]}).collect();
 let expected:Vec<Row>=rows.iter().enumerate().filter(|(i,_)| *i+1==keys.len() || keys[*i]!=keys[*i+1]).map(|(_,r)|r.clone()).collect();
 let p=rows.as_ptr();let cap=rows.capacity();
 compact(&mut rows);
 assert_eq!(rows,expected);assert_eq!(rows.as_ptr(),p);assert_eq!(rows.capacity(),cap);
 compact(&mut rows);assert_eq!(rows,expected);
}
#[test] fn exhaustive_runs() {
 for n in 0..=8 {for mut bits in 0..3usize.pow(n) {
  let keys:Vec<_>=(0..n).map(|_|{let k=bits%3;bits/=3;k as u64}).collect();check(&keys);
 }}
}
#[test] fn every_key_bit_and_endpoints() {
 for bit in 0..64 {check(&[0,1<<bit,1<<bit,0,u64::MAX,u64::MAX,1<<bit]);}
 for key in [0,1,u64::MAX,1<<63] {check(&[]);check(&[key]);check(&[key,key]);}
}
#[test] fn run_boundaries_and_unsorted_inputs() {
 for n in [2,3,19,20,21,63,64,65,127,128,129,255,256,1024] {
  for run in [1,2,3,7,64,1024] {check(&(0..n).map(|i|((i/run)%3) as u64).collect::<Vec<_>>());}
  check(&vec![u64::MAX;n]);
  for at in [0,n/2,n-1] {let mut keys:Vec<_>=(0..n as u64).collect();if at>0 {keys[at]=keys[at-1];}check(&keys);}
 }
}
#[test] fn abi() {assert_eq!(std::mem::size_of::<Row>(),40);assert_eq!(std::mem::offset_of!(Row,payload),8);assert_eq!(std::mem::align_of::<Row>(),8);}
