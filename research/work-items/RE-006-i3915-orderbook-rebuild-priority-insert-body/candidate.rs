// MIT. Independently authored priority insertion probe; standard library owns storage.
use std::collections::{BTreeMap, VecDeque, btree_map};
use std::cmp::Reverse;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key { pub priority: Reverse<u32>, pub oid: u64 }
pub enum Map { Small(VecDeque<(Key, usize)>), Large(BTreeMap<Key, usize>) }
enum Entry<'a> { Vacant(Vacant<'a>), Occupied(Occupied<'a>) }
enum Vacant<'a> { Small { map: &'a mut VecDeque<(Key,usize)>, key: Key, idx: usize }, Large(btree_map::VacantEntry<'a,Key,usize>) }
enum Occupied<'a> { Small { map: &'a mut VecDeque<(Key,usize)>, idx: usize }, Large(btree_map::OccupiedEntry<'a,Key,usize>) }
impl Map {
    fn entry(&mut self, key: Key) -> Entry<'_> {
        if let Self::Large(tree) = self { if tree.len() < 32 { *self = Self::Small(std::mem::take(tree).into_iter().collect()); } }
        let position = if let Self::Small(rows) = self {
            let position = rows.binary_search_by(|(k,_)| k.cmp(&key));
            if position.is_err() && rows.len() >= 64 { *self = Self::Large(std::mem::take(rows).into_iter().collect()); }
            Some(position)
        } else { None };
        match self {
            Self::Small(rows) => match position.expect("compact map was searched") {
                Ok(idx) => Entry::Occupied(Occupied::Small { map: rows, idx }),
                Err(idx) => Entry::Vacant(Vacant::Small { map: rows, key, idx }),
            },
            Self::Large(tree) => match tree.entry(key) {
                btree_map::Entry::Vacant(e) => Entry::Vacant(Vacant::Large(e)),
                btree_map::Entry::Occupied(e) => Entry::Occupied(Occupied::Large(e)),
            }
        }
    }
}
impl<'a> Occupied<'a> {
    #[inline(always)] fn into_mut(self) -> &'a mut usize {
        match self { Self::Small { map,idx } => &mut map.get_mut(idx).expect("Out of bounds access").1, Self::Large(e) => e.into_mut() }
    }
}
impl<'a> Vacant<'a> {
    #[inline(always)] fn insert(self, value: usize) -> &'a mut usize {
        match self {
            Self::Small {map,key,idx} => { map.insert(idx,(key,value)); Occupied::Small {map,idx} },
            Self::Large(e) => Occupied::Large(e.insert_entry(value)),
        }.into_mut()
    }
}
#[unsafe(no_mangle)]
pub fn priority_insert(map: &mut Map, key: Key, value: usize) -> Option<usize> {
    match map.entry(key) {
        Entry::Occupied(e) => Some(std::mem::replace(e.into_mut(), value)),
        Entry::Vacant(e) => { e.insert(value); None }
    }
}
#[cfg(test)] mod tests {
    use super::*;
    fn key(i: u64) -> Key { Key { priority: Reverse((i % 3) as u32), oid: i } }
    fn rows(m: &Map) -> Vec<(Key,usize)> { match m { Map::Small(r)=>r.iter().copied().collect(), Map::Large(t)=>t.iter().map(|(k,v)|(*k,*v)).collect() } }
    #[test] fn boundaries_and_replacement() {
        for n in [0,1,2,30,31,32,33,63,64,65,128] {
            for tree in [false,true] { for hit in [false,true] {
                if hit && n==0 {continue}
                let mut reference: BTreeMap<_,_>=(0..n).map(|i|(key(i),i as usize)).collect();
                let mut m=if tree {Map::Large(reference.clone())} else {Map::Small(reference.iter().map(|(k,v)|(*k,*v)).collect())};
                let k=key(if hit {n/2} else {u64::MAX});
                assert_eq!(priority_insert(&mut m,k,usize::MAX),reference.insert(k,usize::MAX));
                assert_eq!(rows(&m),reference.into_iter().collect::<Vec<_>>());
                let stays_tree=(tree && n>=32) || (!hit && n>=64);
                assert_eq!(matches!(m,Map::Large(_)),stays_tree,"n={n} tree={tree} hit={hit}");
            }}
        }
    }
    #[test] fn wrapped_ring_and_priority_order() {
        for n in 1..=64 { for head in 0..=n {
            let mut sorted:Vec<_>=(0..n).map(|i|(key(i),i as usize)).collect(); sorted.sort();
            let mut ring=VecDeque::with_capacity(n as usize+1);
            for _ in 0..head {ring.push_back((key(0),0));}
            for _ in 0..head {ring.pop_front();}
            ring.extend(sorted.iter().copied());
            let mut m=Map::Small(ring);
            for &(k,v) in &sorted { assert_eq!(priority_insert(&mut m,k,v+900),Some(v)); }
            assert!(matches!(m,Map::Small(_)));
            assert_eq!(rows(&m),sorted.into_iter().map(|(k,v)|(k,v+900)).collect::<Vec<_>>());
        }}
        let keys=[Key{priority:Reverse(0),oid:0},Key{priority:Reverse(u32::MAX),oid:u64::MAX},Key{priority:Reverse(u32::MAX),oid:0}];
        let mut m=Map::Small(VecDeque::new());
        for k in keys {assert_eq!(priority_insert(&mut m,k,0),None);}
        assert_eq!(rows(&m).into_iter().map(|r|r.0).collect::<Vec<_>>(),vec![keys[2],keys[1],keys[0]]);
    }
}
