// MIT. Linear bound oracle, independent of binary-search implementation.
#[path="range.rs"] mod recovered;
use recovered::{Key, Map, Range, priority_range};
use std::{cmp::Reverse, collections::{BTreeMap, VecDeque}, ops::Bound::{self, *}};
fn key(p:u32, id:u64)->Key { Key {priority:Reverse(p),oid:id} }
fn before(a:Key,b:Key)->bool { a.priority.0>b.priority.0 || (a.priority.0==b.priority.0 && a.oid<b.oid) }
fn allowed(k:Key, lo:Bound<Key>, hi:Bound<Key>)->bool {
    let lower=match lo { Unbounded=>true, Included(x)=>!before(k,x), Excluded(x)=>before(x,k) };
    let upper=match hi { Unbounded=>true, Included(x)=>!before(x,k), Excluded(x)=>before(k,x) };
    lower && upper
}
fn rows(r:Range<'_,Key,usize>)->Vec<(Key,usize)> {
    match r { Range::Empty=>vec![], Range::Small(i)=>i.copied().collect(), Range::Large(i)=>i.map(|(k,v)|(*k,*v)).collect() }
}
#[test]
fn all_bounds_wraps_and_tree() {
    let keys:Vec<_>=[u32::MAX,9,1,0].into_iter().flat_map(|p|[0,1, u64::MAX].into_iter().map(move |id|key(p,id))).collect();
    let endpoints:Vec<_>=[Unbounded].into_iter().chain(keys.iter().flat_map(|k|[Included(*k),Excluded(*k)] )).chain([Included(key(2,7)),Excluded(key(2,7))]).collect();
    let mut n=0;
    for len in [0,1,2,6,12] {
        let source:Vec<_>=keys[..len].iter().copied().enumerate().map(|(v,k)|(k,v)).collect();
        for head in 0..16 {
            // Fill all 16 slots then remove the prefix, leaving the requested physical head.
            let mut q=VecDeque::with_capacity(16);
            for _ in 0..head { q.push_back((key(0,0),0)); }
            for _ in 0..head { q.pop_front(); }
            // Empty deque clears head in some implementations: rotate a full allocation instead.
            for i in 0..16 { q.push_back((key(0,0),i)); }
            for _ in 0..head { let x=q.pop_front().unwrap(); q.push_back(x); }
            q.truncate(len);
            for (dst,src) in q.iter_mut().zip(&source) { *dst=*src; }
            let ring=Map::Small(q);
            let tree=Map::Large(source.iter().copied().collect::<BTreeMap<_,_>>());
            for &lo in &endpoints { for &hi in &endpoints {
                let expected:Vec<_>=source.iter().copied().filter(|(k,_)|allowed(*k,lo,hi)).collect();
                assert_eq!(rows(priority_range(&ring,(lo,hi))),expected);
                assert_eq!(rows(priority_range(&tree,(lo,hi))),expected);
                n+=2;
            }}
        }
    }
    assert_eq!(n,116640);
    println!("{n} ring/tree range cases");
}
#[test]
fn empty_variant_distinguishes_invalid_bounds() {
    for m in [Map::Small(VecDeque::new()),Map::Large(BTreeMap::new())] {
        let k=key(7,99);
        assert!(matches!(priority_range(&m,(Excluded(k),Excluded(k))),Range::Empty));
        assert!(matches!(priority_range(&m,(Included(key(0,0)),Included(key(9,0)))),Range::Empty));
        match (&m,priority_range(&m,(Included(k),Included(k)))) {
            (Map::Small(_),Range::Small(_)) | (Map::Large(_),Range::Large(_))=>(),
            _=>panic!("valid empty selection must retain storage variant"),
        }
    }
}
