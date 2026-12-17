// SPDX-License-Identifier: MIT
use super::*;
use std::cell::RefCell;
#[derive(Default)]
struct Seen {calls:usize,keys:Vec<([u8;20],u64)>,remaining:Vec<Entry>,panic:bool,requeue:bool}
thread_local! { static SEEN:RefCell<Seen>=RefCell::new(Seen::default()); }
pub unsafe fn collector(d:Dispatch<'_>)->Vec<ResultRow> {
 SEEN.with(|s| {let mut s=s.borrow_mut();s.calls+=1;s.keys=d.keys.collect();s.remaining=d.tracker.heap.iter().map(|x|x.0).collect();
 assert!(*d.flag);assert_eq!(d.context_a as usize,1);assert_eq!(d.context_b as usize,2);assert_eq!(d.context_c as usize,3);
 if s.requeue {for &(u,id) in &s.keys {d.tracker.heap.push(Reverse(Entry(*d.now,u,id)));}}
 assert!(!s.panic,"injected collector unwind");
 vec![[0x53;160];s.keys.len()]})
}
fn stamp(day:i32,s:u32,n:u32)->Stamp {Stamp(NonZeroI32::new(day).unwrap(),Time(s,n))}
fn user(n:u8)->[u8;20] {let mut u=[0;20];u[19]=n;u}
fn map<K:Ord+Clone,V:Clone>(rows:Vec<(K,V)>,tree:bool,head:usize)->Map<K,V> {
 let t:BTreeMap<_,_>=rows.into_iter().collect();
 if tree {Map::Tree(t)} else {
 let mut r=VecDeque::with_capacity(t.len().max(1));
 let sample=t.iter().next().map(|(k,v)|(k.clone(),v.clone()));
 if let Some(x)=sample {for _ in 0..head {r.push_back(x.clone());r.pop_front();}}
 r.extend(t);Map::Ring(r)
 }
}
fn reference(mut entries:Vec<Entry>,members:&[([u8;20],u64)],now:Stamp)->(Vec<([u8;20],u64)>,Vec<Entry>) {
 // Explicit independent numeric tuple ordering; no heap or Map calls.
 entries.sort_by_key(|e|(e.0.0.get(),e.0.1.0,e.0.1.1,e.1,e.2));
 let mut out=vec![];let mut used=0;
 for e in &entries {
  if !members.contains(&(e.1,e.2)){used+=1;continue}
  if (e.0.0.get(),e.0.1.0,e.0.1.1)>(now.0.get(),now.1.0,now.1.1){break}
  out.push((e.1,e.2));used+=1;
 }
 (out,entries[used..].to_vec())
}
#[test]fn layouts(){
 assert_eq!(std::mem::size_of::<Entry>(),40);
 let e=Entry(stamp(-1,0,0),user(2),u64::MAX);let p=&e as *const _ as usize;
 assert_eq!(&e.2 as *const _ as usize-p,0);assert_eq!(&e.0 as *const _ as usize-p,8);assert_eq!(&e.1 as *const _ as usize-p,20);
 let Map::Ring(wrapped)=map(vec![(0u64,()),(1,()),(2,())],false,1) else {unreachable!()};
 assert!(!wrapped.as_slices().1.is_empty(),"fixture must physically wrap");
 assert_eq!(std::mem::size_of::<Order>(),104);assert_eq!(std::mem::size_of::<Map<u64,Order>>(),32);
 assert_eq!(std::mem::size_of::<([u8;20],Map<u64,Order>)>(),56);
 assert_eq!(std::mem::offset_of!(Tracker,users),24);
 assert_eq!(std::mem::size_of::<Dispatch>(),80);
 assert_eq!(std::mem::size_of::<([u8;20],u64)>(),32);
}
#[test]fn boundary_matrix(){
 let times=[stamp(i32::MIN,0,0),stamp(-1,u32::MAX,u32::MAX),stamp(1,0,0),stamp(1,1,0),stamp(1,1,1),stamp(i32::MAX,u32::MAX,u32::MAX)];
 let ids=[0,1,1<<63,u64::MAX];let mut cases=0;
 for outer in [false,true] {for inner in [false,true] {for head in [0,1,7,31] {for count in [0,1,2,11,12,32,65] {for &now in &times {for mode in 0..3 {
  let mut members=vec![];let mut users=vec![];
  for u in 0..count {let rows:Vec<_>=ids.iter().enumerate().filter(|(i,_)|(i+u)%3!=0).map(|(_,id)|{members.push((user(u as u8),*id));(*id,Order([0;104]))}).collect();users.push((user(u as u8),map(rows,inner,head)));}
  let mut entries=vec![];
  for i in 0..count*3 {entries.push(Entry(times[i%times.len()],user((i%(count+2)) as u8),ids[i%4]));if i%5==0{entries.push(*entries.last().unwrap());}}
  if mode==1 {entries.reverse();}if mode==2 {entries.retain(|e|e.0>=now);}
  let expected=reference(entries.clone(),&members,now);
  let mut t=Tracker{heap:entries.into_iter().map(Reverse).collect(),users:map(users,outer,head)};
  SEEN.with(|s|*s.borrow_mut()=Seen::default());
  let result=drain(&mut t,&now,true,1usize as _,2usize as _,3usize as _);
  SEEN.with(|s|{let s=s.borrow();assert_eq!(s.calls,1);assert_eq!(s.keys,expected.0);assert_eq!(result.len(),expected.0.len());});
  let mut left:Vec<_>=t.heap.into_iter().map(|x|x.0).collect();left.sort();assert_eq!(left,expected.1);cases+=1;
 }}}}}}
 println!("{cases} ring/tree/wrapped/signed-date/duplicate boundary cases");
}
#[test]fn dispatch_after_drain_and_unwind(){
 for panic in [false,true] {
 let now=stamp(1,0,0);let u=user(0);let e=Entry(now,u,7);
 let mut t=Tracker{heap:vec![Reverse(e),Reverse(e)].into(),users:map(vec![(u,map(vec![(7,Order([0;104]))],false,0))],true,0)};
 SEEN.with(|s|*s.borrow_mut()=Seen{panic,requeue:true,..Seen::default()});
 let outcome=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||drain(&mut t,&now,true,1usize as _,2usize as _,3usize as _)));
 assert_eq!(outcome.is_err(),panic);SEEN.with(|s|{let s=s.borrow();assert_eq!(s.keys,vec![(u,7),(u,7)]);assert!(s.remaining.is_empty());assert_eq!(s.calls,1);});
 assert_eq!(t.heap.len(),2); // callback requeues are outside this batch, even on unwind
 }
}
