// Independently authored MIT tests. Vec filtering is the oracle, independent of BTree traversal.
use super::*;
use std::ops::Bound::{self, Excluded, Included, Unbounded};
type Key = (Address, DT);
fn address(n: usize) -> Address {
    let mut a = [0; 20]; a[0] = (n % 5) as u8; a[12..].copy_from_slice(&(n as u64).to_be_bytes()); Address(a)
}
fn time(n: i64) -> DT { DT::default() + chrono::TimeDelta::nanoseconds(n) }
fn accepts(k: &Key, lo: &Bound<Key>, hi: &Bound<Key>) -> bool {
    (match lo { Unbounded => true, Included(v) => k >= v, Excluded(v) => k > v }) &&
    (match hi { Unbounded => true, Included(v) => k <= v, Excluded(v) => k < v })
}
fn exercise(input: &[Key], lo: Bound<Key>, hi: Bound<Key>) {
    let mut want = input.to_vec(); want.sort(); want.dedup();
    let selected: Vec<_> = want.iter().copied().filter(|k| accepts(k, &lo, &hi)).collect();
    let survivors: Vec<_> = want.iter().copied().filter(|k| !accepts(k, &lo, &hi)).collect();
    let mut tree: BTreeSet<_> = input.iter().copied().collect();
    let got: Vec<_> = tree.extract_if((lo,hi), |_| true).collect();
    assert_eq!(got, selected); assert_eq!(tree.into_iter().collect::<Vec<_>>(), survivors);
}
#[test]
fn bounds_and_tree_depths() {
    for n in [0,1,2,10,11,12,23,64,255,1024] {
        let mut keys: Vec<_> = (0..n).rev().map(|i| (address(i),time(i as i64-300))).collect();
        if n>0 { keys.push(keys[0]); }
        exercise(&keys,Unbounded,Unbounded);
        for i in [0,n/2,n,n+1] {
            let pivot=(address(i),time(i as i64-300));
            for bound in [Included(pivot),Excluded(pivot)] {
                exercise(&keys,bound,Unbounded);
                exercise(&keys,Unbounded,bound);
            }
            exercise(&keys,Included(pivot),Included(pivot));
            exercise(&keys,Included(pivot),Excluded(pivot));
        }
    }
}
#[test]
fn address_and_timestamp_ordering() {
    let times=[DT::MIN,time(-86_400_000_000_000),time(-1),time(0),time(1),time(86_400_000_000_000),DT::MAX];
    let mut keys=Vec::new();
    for byte in 0..20 { for value in [0,1,127,128,255] {
        let mut a=[0;20];a[byte]=value;
        for t in times { keys.push((Address(a),t)); }
    }}
    for pivot in keys.iter().step_by(7).copied() {
        exercise(&keys,Included(pivot),Unbounded); exercise(&keys,Excluded(pivot),Unbounded);
    }
}
#[test]
fn pending_owner_compaction_and_deadline_equality() {
    for mask in 0..256u16 {
        let now=time(0);let mut pending=IndexMap::new();let mut expected=Vec::new();let mut gone=Vec::new();
        for owner in 0..8 {
            let rows: Vec<_>= (0..8).map(|i|(address(i), time(if mask & (1<<i)!=0 {0} else {1}))).collect();
            let rows=if owner%3==0 {Vec::new()} else {rows};
            let remain: Vec<_>=rows.iter().copied().filter(|k| k.1>now).collect();
            gone.extend(rows.iter().filter(|k|k.1<=now).map(|k|k.0));
            if !remain.is_empty() {let mut remain=remain;remain.sort();expected.push((address(owner+100),remain));}
            pending.insert(address(owner+100),rows.into_iter().collect());
        }
        gone.sort();gone.dedup();let mut t=Tracker{pending};
        assert_eq!(t.clean(&now).into_iter().collect::<Vec<_>>(),gone);
        assert_eq!(t.pending.iter().map(|(a,s)|(*a,s.iter().copied().collect::<Vec<_>>())).collect::<Vec<_>>(),expected);
        assert!(t.clean(&now).is_empty());
    }
}
