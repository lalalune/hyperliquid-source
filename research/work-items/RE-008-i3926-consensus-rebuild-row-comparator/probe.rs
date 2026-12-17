//! MIT. Independent composition of the observed three-stage row comparison.
#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path="../RE-001-i3914-l1-map-eq-and-cmp-wave2/l1_map_eq_cmp.rs"]
pub mod maps;
use std::{cmp::Ordering, collections::{BTreeSet, btree_set}};
#[repr(C)]
pub struct Row { pub word: u64, pub map: maps::L1Map<[u8;20], u64>, pub keys: BTreeSet<[u8;20]> }
struct Keys<'a>(btree_set::Iter<'a,[u8;20]>);
impl<'a> Iterator for Keys<'a> {
    type Item = &'a [u8;20];
    #[inline(never)]
    fn next(&mut self) -> Option<Self::Item> { self.0.next() }
}
#[inline(never)]
pub fn compare_history(_: &(), left: &&Row, right: &&Row) -> Ordering {
    let order = left.word.cmp(&right.word);
    if order != Ordering::Equal { return order; }
    let order = left.map.cmp(&right.map);
    if order != Ordering::Equal { return order; }
    Keys(left.keys.iter()).cmp(Keys(right.keys.iter()))
}
fn main() { std::hint::black_box(compare_history as fn(&(), &&Row, &&Row) -> Ordering); }

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    fn row(word: u64, entries: &[([u8;20],u64)], keys: &[[u8;20]], tree: bool) -> Row {
        Row { word, map: if tree { maps::L1Map::Large(entries.iter().copied().collect()) }
            else { maps::L1Map::Small(entries.iter().copied().collect::<VecDeque<_>>()) },
            keys: keys.iter().copied().collect() }
    }
    fn compare(a: &Row,b: &Row) -> Ordering { compare_history(&(), &a, &b) }
    fn oracle(a: &Row,b: &Row) -> Ordering {
        let am:Vec<_> = a.map.iter().map(|(k,v)| (*k,*v)).collect();
        let bm:Vec<_> = b.map.iter().map(|(k,v)| (*k,*v)).collect();
        let ak:Vec<_> = a.keys.iter().copied().collect();
        let bk:Vec<_> = b.keys.iter().copied().collect();
        (a.word,am,ak).cmp(&(b.word,bm,bk))
    }
    #[test]
    fn layout() {
        assert_eq!(std::mem::size_of::<Row>(),64);
        assert_eq!(std::mem::offset_of!(Row,map),8);
        assert_eq!(std::mem::offset_of!(Row,keys),40);
    }
    #[test]
    fn unsigned_precedence_and_prefixes() {
        for value in [0,1,1<<63,u64::MAX] {
            for other in [0,1,1<<63,u64::MAX] {
                for tree in [false,true] {
                    let a=row(value,&[([0;20],other)],&[[255;20]],tree);
                    let b=row(other,&[([0;20],value)],&[],!tree);
                    assert_eq!(compare(&a,&b),oracle(&a,&b));
                }
            }
        }
        let a=row(0,&[([0;20],u64::MAX)],&[],false);
        let b=row(0,&[([1;20],0)],&[],true);
        assert_eq!(compare(&a,&b),Ordering::Less); // key precedes value
        let a=row(0,&[],&[[0;20]],false);
        let b=row(0,&[],&[[0;20],[1;20]],true);
        assert_eq!(compare(&a,&b),Ordering::Less);
        assert_eq!(compare(&b,&a),Ordering::Greater);
    }
    #[test]
    fn all_key_bytes_and_tree_boundaries() {
        for n in [0,1,2,11,12,20,21,64,65,128,256] {
            let entries:Vec<_>=(0..n).map(|i| {let mut k=[0;20]; k[..8].copy_from_slice(&(i as u64).to_be_bytes()); (k,i as u64)}).collect();
            let keys:Vec<_>=entries.iter().map(|e|e.0).collect();
            let a=row(7,&entries,&keys,false);
            let b=row(7,&entries,&keys,true);
            assert_eq!(compare(&a,&b),Ordering::Equal);
            for pos in 0..20 {
                let mut changed=keys.clone(); let mut key=[0;20];key[pos]=255;
                if let Some(i)=changed.iter().position(|k| *k==key) { changed.remove(i); } else { changed.push(key); }
                let c=row(7,&entries,&changed,true);
                assert_eq!(compare(&a,&c),oracle(&a,&c));
                assert_ne!(compare(&a,&c),Ordering::Equal);
                let c=row(7,&[(key,u64::MAX)],&keys,false);
                assert_eq!(compare(&a,&c),oracle(&a,&c));
            }
        }
    }
    #[test]
    fn map_visitation_is_not_sorting() {
        let e=[([2;20],1),([1;20],2)];
        let a=row(1,&e,&[],false);let b=row(1,&e,&[],true);
        assert_eq!(compare(&a,&b),Ordering::Greater);
        // Deliberately sorting the flat rows would erase this observed distinction.
        let sorted:BTreeMap<_,_>=e.into_iter().collect();
        let c=row(1,&sorted.into_iter().collect::<Vec<_>>(),&[],false);
        assert_eq!(compare(&b,&c),Ordering::Equal);
    }
}
