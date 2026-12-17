// MIT. Executes reconstructed Rust only; target bytes are never executable.
mod probe;
use std::{io::{self,BufRead},collections::{BTreeMap,VecDeque}};
use node115_assets::{meta::{SpotMeta,SpotTokenMeta,TokenScaleMap},pdi::Token};
fn main(){
 std::panic::set_hook(Box::new(|_|{}));
 for line in io::stdin().lock().lines(){
  let v:Vec<u64>=line.unwrap().split_whitespace().map(|x|x.parse().unwrap()).collect();
  let (quantity,token,param,present,zero_wei,size,wei,len)=(v[0],v[1],v[2],v[3]!=0,v[4] as u8,v[5] as u8,v[6] as u8,v[7] as usize);
  let mut rows=vec![];let mut native=vec![];
  for i in 0..len {
   let (s,w)=if i==0 {(size,zero_wei)} else {(size,wei)};
   rows.push(SpotTokenMeta{sz_decimals:s,wei_decimals:w});
   native.push(probe::Token{opaque:[0;9],size:s,wei:w,tail:[0;0x158-0x4a]});
  }
  let logical=SpotMeta::new(vec![],rows);
  // Exercise both map forms, including wrapped ring storage and multi-level trees.
  let count=*v.get(8).unwrap_or(&48);
  let entries:Vec<(u64,u64)>=(0..count).filter(|i|*i!=token).map(|i|(i,17)).chain(if present{Some((token,param))}else{None}).collect();
  let tree:BTreeMap<_,_>=entries.into_iter().collect();
  let mut ring=VecDeque::with_capacity(tree.len()+13);
  for _ in 0..30 {ring.push_back((u64::MAX,0));}
  for _ in 0..30 {ring.pop_front();}
  for x in &tree {ring.push_back((*x.0,*x.1));}
  let native_meta=probe::Meta{prefix:[0;3],tokens:native,rest:[0;0x288-0x30],params:probe::map::Map::Small(ring.clone())};
  let mut outcomes=vec![];
  for mode in 0..4 {
   let result=if mode<2 {
    let map=if mode==0{TokenScaleMap::Small(ring.clone())}else{TokenScaleMap::Large(tree.clone())};
    logical.token_scale_clamped(Token(token),quantity,&map).map_err(|_|())
   } else {
    let mut m=probe::Meta{prefix:[0;3],tokens:native_meta.tokens.iter().map(|r|probe::Token{opaque:r.opaque,size:r.size,wei:r.wei,tail:r.tail}).collect(),rest:[0;0x288-0x30],params:if mode==2{probe::map::Map::Small(ring.clone())}else{probe::map::Map::Large(tree.clone())}};
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(||probe::clamped(&mut m,token as usize,quantity))).map_err(|_|())
   };
   outcomes.push(result.map(|n|n.to_string()).unwrap_or_else(|_|"error".into()));
  }
  assert!(outcomes.iter().all(|x|*x==outcomes[0]));println!("{}",outcomes[0]);
 }
}
