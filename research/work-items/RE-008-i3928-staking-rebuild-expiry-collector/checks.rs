#[cfg(test)]
mod checks {
 use super::*;
 use std::collections::{BTreeMap,VecDeque};
 fn key(i:usize)->Address {let mut k=[0xa5;20];k[0..8].copy_from_slice(&(i as u64).to_be_bytes());k[19]=(i%251)as u8;k}
 #[test]
 fn all_representations_and_cutoffs(){
  let mut cases=0; let mut wrapped=0;
  for n in [0,1,2,3,4,5,7,8,9,11,12,13,31,32,33,63,64,65,127,256] {
   for pattern in 0..5 {
    let rows:Vec<_>=(0..n).map(|i|(key(i),Retired{stamp:match pattern{0=>0,1=>u64::MAX,2=>(i%7) as u64,3=>[0,1,(1<<63)-1,1<<63,u64::MAX][i%5],_=> (n-i) as u64},owner:key(n+i)})).collect();
    for epoch in [0,1,2,3,4,5,6,7,8,31,32,63,64,255,256,257,(1<<63)-1,1<<63,u64::MAX-1,u64::MAX]{
     // Independent oracle enumerates the fixture, without the native iterator.
     let want:Vec<_>=rows.iter().filter(|(_,r)|r.stamp<epoch).map(|(k,_)|*k).collect();
     for reverse in [false,true] {
      let mut tree=BTreeMap::new();
      if reverse {for (k,v) in rows.iter().rev(){tree.insert(*k,*v);}} else {for (k,v) in &rows{tree.insert(*k,*v);}}
      assert_eq!(expired(Iter::Large(tree.iter()),&epoch),want);
      assert_eq!(tree.into_iter().collect::<Vec<_>>(),rows);cases+=1;
     }
     for spare in [0,1,3] {
      let mut ring=VecDeque::with_capacity(n+spare);
      // Fill then pop to move the physical head without changing logical rows.
      let cap=ring.capacity();
      for head in [0,1,cap/2,cap.saturating_sub(1)] {
       ring.clear(); for _ in 0..cap {ring.push_back((key(999),Retired{stamp:99,owner:key(999)}));}
       for _ in 0..head.min(cap){let x=ring.pop_front().unwrap();ring.push_back(x);}
       while ring.pop_back().is_some(){}
       ring.extend(rows.iter().copied());
       if !ring.as_slices().1.is_empty(){wrapped+=1;}
       assert_eq!(expired(Iter::Small(ring.iter()),&epoch),want);
       assert_eq!(ring.iter().copied().collect::<Vec<_>>(),rows);cases+=1;
      }
     }
    }
   }
  }
  assert!(wrapped>0);
  println!("{cases} collector cases, {wrapped} physically wrapped inputs");
 }
 #[test]
 fn tail_key_owner_and_partial_iterators(){
  let mut rows=VecDeque::new();
  for i in 0..40 {let mut k=[7;20];k[19]=i;rows.push_back((k,Retired{stamp:(i%3)as u64,owner:[8;20]}));}
  let tree:BTreeMap<_,_>=rows.iter().copied().collect();
  for front in 0..=40 {for back in 0..=40-front {
   let want:Vec<_>=rows.iter().skip(front).take(40-front-back).filter(|(_,v)|v.stamp<2).map(|(k,_)|*k).collect();
   let mut r=rows.iter();let mut t=tree.iter();
   for _ in 0..front{r.next();t.next();}for _ in 0..back{r.next_back();t.next_back();}
   assert_eq!(expired(Iter::Small(r),&2),want);assert_eq!(expired(Iter::Large(t),&2),want);
  }}
  assert_eq!(std::mem::size_of::<(Address,Retired)>(),56);
  assert_eq!(std::mem::size_of::<Retired>(),32);
  println!("1722 partial iterator cases; 56-byte row, 32-byte value");
 }
}
