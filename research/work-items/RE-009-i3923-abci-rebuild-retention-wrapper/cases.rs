use super::*;
use std::collections::{BTreeMap,VecDeque};

fn check(m: L1Map<u64,[u8;32]>, keys: &[u64]) {
    let mut it=m.iter();
    for &k in keys.iter().rev() {
        let (actual,value)=it.next_back().unwrap();
        assert_eq!(*actual,k);
        assert_eq!(*value,[k as u8;32]);
    }
    assert!(it.next_back().is_none());
    assert!(it.next_back().is_none());
    let mut it=m.iter();
    let (mut lo,mut hi)=(0,keys.len());
    while lo<hi {
        assert_eq!(*it.next().unwrap().0,keys[lo]);lo+=1;
        if lo<hi {hi-=1;assert_eq!(*it.next_back().unwrap().0,keys[hi]);}
    }
    assert!(it.next_back().is_none());
    assert!(it.next().is_none());
}
#[test]
fn reverse_and_interleaved_tree_boundaries() {
    for n in [0,1,11,12,49,50,51,64,65,127,1024] {
        let mut keys:Vec<_>=(0..n).map(|k|k*7919).collect();
        if n>1 { keys[n as usize-1]=u64::MAX; }
        let t:BTreeMap<_,_>=keys.iter().map(|&k|(k,[k as u8;32])).collect();
        check(L1Map::Large(t),&keys);
    }
}
#[test]
fn every_flat_ring_head_and_empty_exhaustion() {
    for n in [0,1,2,49,50,51,64] {
        for head in 0..=n+3 {
            let mut q=VecDeque::with_capacity(n+4);
            for _ in 0..q.capacity() {q.push_back((0,[0;32]));}
            q.rotate_left(head % q.len());
            q.truncate(n);
            for (i,row) in q.iter_mut().enumerate(){*row=(i as u64,[i as u8;32]);}
            let keys:Vec<_>=(0..n as u64).collect();
            check(L1Map::Small(q),&keys);
        }
    }
}
#[test]
fn retention_cutoff_and_replacement() {
    for tree in [false,true] {
        let rows=(100..151u64).map(|k|(k,[k as u8;32]));
        let mut m=if tree {L1Map::Large(rows.collect())} else {L1Map::Small(rows.collect())};
        publish(&mut m,130,[9;32]);
        assert_eq!(m.len(),50);assert!(m.get(&100).is_none());
        assert_eq!(m.get(&130),Some(&[9;32]));
        publish(&mut m,1,[1;32]);assert_eq!(m.len(),50);assert!(m.get(&1).is_none());
        publish(&mut m,u64::MAX,[255;32]);assert!(m.get(&101).is_none());
        assert_eq!(m.get(&u64::MAX),Some(&[255;32]));
    }
}
