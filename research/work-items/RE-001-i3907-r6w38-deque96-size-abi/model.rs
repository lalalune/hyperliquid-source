// Independently authored MIT model. Names describe observations, not source names.
// No unsafe operations; no_mangle exports are confined to the probe object.
use std::collections::VecDeque;
#[repr(C)]
#[derive(Clone, Debug)]
pub struct Record {
    pub octets: [u8;20],
    pub first: [u64;4],
    pub second: [u64;4],
    pub flag: bool,
}
#[no_mangle]
pub fn deque_len(x: &VecDeque<Record>) -> usize { x.len() }
#[no_mangle]
pub fn vector_len(x: &Vec<Record>) -> usize { x.len() }
#[no_mangle]
pub fn deque_spans(x: &VecDeque<Record>) -> (usize, usize, usize, usize) {
    let (a,b)=x.as_slices(); (a.as_ptr() as usize,a.len(),b.as_ptr() as usize,b.len())
}
#[derive(Debug,PartialEq,Eq)]
pub struct Overflow;
fn add(n: &mut usize, k: usize) -> Result<(),Overflow> {
    *n=n.checked_add(k).ok_or(Overflow)?; Ok(())
}
fn integer(n: &mut usize,v:u64) -> Result<(),Overflow> {
    add(n,1)?;
    let tail=if v<251 {0} else if v<65536 {2} else if v<=u32::MAX as u64 {4} else {8};
    add(n,tail)
}
// Deliberately modeled overflow outcome; target panics, not Result<_,Overflow>.
// Trace records helper inputs only, to distinguish order that final size cannot.
pub fn size(x:&VecDeque<Record>,n:&mut usize,trace:&mut Vec<u64>) -> Result<(),Overflow> {
    integer(n,x.len() as u64)?;
    for r in x {
        add(n,20)?;
        for v in r.first.into_iter().chain(r.second) { trace.push(v); integer(n,v)?; }
        add(n,1)?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
 use super::*;
 fn rec(i:u64)->Record {Record {octets:[255;20],first:[i,251,65536,u32::MAX as u64+1],second:[250,65535,u32::MAX as u64,u64::MAX],flag:true}}
 #[test] fn record_abi() {
    assert_eq!(std::mem::size_of::<Record>(),96);
    assert_eq!(std::mem::align_of::<Record>(),8);
    assert_eq!(std::mem::offset_of!(Record,first),24);
    assert_eq!(std::mem::offset_of!(Record,second),56);
    assert_eq!(std::mem::offset_of!(Record,flag),88);
    assert_eq!(std::mem::size_of::<VecDeque<Record>>(),32);
    assert_eq!(std::mem::size_of::<Vec<Record>>(),24);
 }
 #[test] fn split_order_and_size() {
    let mut cases=0;
    for cap in 1..=16 {
      for len in 0..=cap { for rotations in 0..=2*cap {
        let mut q=VecDeque::with_capacity(cap);
        for i in 0..cap {q.push_back(rec(i as u64));}
        for i in 0..rotations {q.pop_front();q.push_back(rec((cap+i) as u64));}
        q.truncate(len);
        let (a,b)=q.as_slices();
        let expected:Vec<u64>=a.iter().chain(b).flat_map(|r|r.first.into_iter().chain(r.second)).collect();
        let mut trace=vec![];let mut n=0;size(&q,&mut n,&mut trace).unwrap();
        assert_eq!(trace,expected);assert_eq!(n,1+57*len);
        assert_eq!(trace.chunks_exact(8).map(|x|x[0]).collect::<Vec<_>>(),(rotations..rotations+len).map(|i|i as u64).collect::<Vec<_>>());
        cases+=1;
      }}
    }
    println!("split cases={cases}");
 }
 #[test] fn empty_and_integer_boundaries() {
    let mut n=0; size(&VecDeque::new(),&mut n,&mut vec![]).unwrap();assert_eq!(n,1);
    for (v,w) in [(0,1),(250,1),(251,3),(65535,3),(65536,5),(u32::MAX as u64,5),(u32::MAX as u64+1,9),(u64::MAX,9)] {
      let mut n=0;integer(&mut n,v).unwrap();assert_eq!(n,w);
      let mut n=usize::MAX-w;integer(&mut n,v).unwrap();assert_eq!(n,usize::MAX);
      let mut n=usize::MAX-w+1;assert_eq!(integer(&mut n,v),Err(Overflow));
      assert_eq!(n,if w==1 {usize::MAX} else {usize::MAX-w+2});
    }
 }
 #[test] fn partial_state_boundaries() {
    let q=VecDeque::from([Record {octets:[0;20],first:[0;4],second:[0;4],flag:false}]);
    // Prefix, fixed 20 octets, eight one-octet integers, flag: total 30.
    for room in 0..=31 {
      let start=usize::MAX-room;let mut n=start;let mut trace=vec![];
      let outcome=size(&q,&mut n,&mut trace);
      assert_eq!(outcome.is_ok(),room>=30);
      if room==0 {assert_eq!(n,start);assert!(trace.is_empty());}
      else if room<21 {assert_eq!(n,start+1);assert!(trace.is_empty());}
      else if room<29 {assert_eq!(n,usize::MAX);assert_eq!(trace.len(),room-21+1);}
      else {assert_eq!(trace.len(),8);assert_eq!(n,if room==29 {usize::MAX} else {start+30});}
    }
 }
 #[test] fn count_prefix_boundaries() {
    for (len,prefix) in [(250,1),(251,3),(252,3),(65535,3),(65536,5)] {
      let q=VecDeque::from(vec![Record {octets:[0;20],first:[0;4],second:[0;4],flag:false};len]);
      let mut n=0;size(&q,&mut n,&mut vec![]).unwrap();assert_eq!(n,prefix+29*len);
    }
 }
 #[test] fn raw_32_bytes_is_not_four_varints() {
    let q=VecDeque::from([Record {octets:[251;20],first:[0;4],second:[0;4],flag:false}]);
    let mut n=0;size(&q,&mut n,&mut vec![]).unwrap();assert_eq!(n,30);
    assert_ne!(n,1+20+32+32+1);
 }
}
