use super::{history::Heights, probe};
use std::collections::{BTreeMap, VecDeque};
type Row=(u64,[u64;9]);
fn row(i:usize)->Row { (u64::MAX-4096+i as u64, [!(i as u64);9]) }
fn check<'a>(it:Heights<'a>, expected:Vec<&'a u64>, take:usize){
 let got=probe(it,take);
 assert_eq!(got.len(),expected.len().min(take));
 for (a,b) in got.iter().zip(expected) {assert_eq!(**a,*b); assert!(std::ptr::eq(*a,b));}
 assert_eq!(got.capacity(),if got.is_empty(){0}else{got.len().max(4)});
}
#[test]
fn every_flat_split_and_take_boundary(){
 for n in [0,1,2,4,9,10,11,31,32,63,64,65,128] {
  let mut ring=VecDeque::with_capacity(n+3);
  for i in 0..n {ring.push_back(row(i));}
  for rotation in 0..n+3 {
   let expected=ring.iter().map(|x|&x.0).collect::<Vec<_>>();
   for take in [0,1,3,4,9,10,11,n,n+1,usize::MAX] {
    check(Heights::Flat(ring.iter()),expected.clone(),take);
   }
   // Rotate physical storage while restoring logical keys and opaque values.
   if n>0 {ring.pop_front();ring.push_back(row(0));for (i,r) in ring.iter_mut().enumerate(){*r=row(i);}}
   assert!(rotation<n+3);
  }
 }
}
#[test]
fn multilevel_tree_and_borrow_identity(){
 for n in [0,1,4,10,11,12,31,32,64,65,128,1024] {
  let tree=(0..n).map(row).collect::<BTreeMap<_,_>>();
  let expected=tree.keys().collect::<Vec<_>>();
  for take in [0,1,3,4,9,10,11,n,n+1,usize::MAX] {
   check(Heights::Tree(tree.iter()),expected.clone(),take);
  }
  assert_eq!(tree.len(),n);
 }
}
#[test]
fn partially_consumed_inputs(){
 let ring=(0..20).map(row).collect::<VecDeque<_>>();
 let mut it=ring.iter();it.next();it.next_back();
 check(Heights::Flat(it),ring.iter().skip(1).take(18).map(|r|&r.0).collect(),10);
 let tree=(0..128).map(row).collect::<BTreeMap<_,_>>();
 let mut it=tree.iter();it.next();it.next_back();
 check(Heights::Tree(it),tree.keys().skip(1).take(126).collect(),usize::MAX);
}
