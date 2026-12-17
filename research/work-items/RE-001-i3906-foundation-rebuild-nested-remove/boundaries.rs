// MIT. Offline tests of the same layout witness as the compared compiler function.
use std::collections::{BTreeMap, VecDeque, btree_map::Entry};
type Key = [u8;20];
type Value = Result<VecDeque<(((Key,),),[u64;9])>, BTreeMap<((Key,),),[u64;9]>>;
fn key(n:u64)->Key { let mut k=[0;20];k[12..].copy_from_slice(&n.to_be_bytes());k }
fn value(n:u64)->Value {
    if n%2==0 { Ok(VecDeque::from([(((key(n),),),[n;9])])) }
    else { Err(BTreeMap::from([(((key(n),),),[n;9])])) }
}
#[test]
fn remove_entry_preserves_value_and_neighbors() {
 for n in [1,2,10,11,12,31,32,33,121,255] {
  for reverse in [false,true] {
   let mut map:BTreeMap<Key,Value>=(0..n).map(|i|(key(i),value(i))).collect();
   let order:Vec<_>=if reverse {(0..n).rev().collect()} else {(0..n).collect()};
   for i in order {
    let removed=match map.entry(key(i)) {Entry::Occupied(e)=>e.remove_entry(),_=>panic!("missing")};
    assert_eq!(removed,(key(i),value(i)));assert!(!map.contains_key(&key(i)));
    for (k,v) in &map {let num=u64::from_be_bytes(k[12..].try_into().unwrap());assert_eq!(v,&value(num));}
   }
   assert!(map.is_empty());assert!(matches!(map.entry(key(0)),Entry::Vacant(_)));
  }
 }
}
#[test]
fn unsigned_extremes_and_replacement() {
 let values=[0,1,1u64<<63,u64::MAX-1,u64::MAX];
 let mut map:BTreeMap<Key,Value>=values.into_iter().map(|n|(key(n),value(n))).collect();
 let replacement:Value=Ok(VecDeque::new());
 assert_eq!(map.insert(key(u64::MAX),replacement.clone()),Some(value(u64::MAX)));
 if let Entry::Occupied(e)=map.entry(key(u64::MAX)) {assert_eq!(e.remove_entry(),(key(u64::MAX),replacement));} else {panic!()}
 for n in [1u64<<63,0,u64::MAX-1,1] {if let Entry::Occupied(e)=map.entry(key(n)) {assert_eq!(e.remove_entry(),(key(n),value(n)));} else {panic!()}}
 assert!(map.is_empty());
}
