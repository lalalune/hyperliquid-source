#![forbid(unsafe_code)]

use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Clean-room reconstruction of Hyperliquid node #115's hybrid `L1Map<K, V>`
/// (`Small(VecDeque<(K, V)>) | Large(BTreeMap<K, V>)`) for verifying Wave 2
/// `Result<L1Map<K, V>, rmp_serde::decode::Error>`, `Result<L1Map<K, V>, serde_json::Error>`,
/// `Option<L1Map>`, tuple-wrapped `L1Map`, `ArcInner<L1Map>`, and outlined-`IntoIter`/`VecDeque`
/// `drop_in_place` FDEs (`foundation`, `base/src/l1_map.rs`).
pub const SMALL_CAPACITY_THRESHOLD: usize = 64;

static SINK: AtomicU64 = AtomicU64::new(0);

#[inline(never)]
fn ext_sink(x: u64) {
    SINK.fetch_add(x, Ordering::Relaxed);
    if black_box(x) == 0x1234 {
        panic!("sink");
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub const fn new() -> Self {
        Self::Small(VecDeque::new())
    }

    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::Small(v) => v.len(),
            Self::Large(m) => m.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn is_large(&self) -> bool {
        matches!(self, Self::Large(_))
    }
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self {
            Self::Small(ring) => match ring.binary_search_by(|(k, _)| k.cmp(&key)) {
                Ok(idx) => Some(std::mem::replace(&mut ring[idx].1, value)),
                Err(idx) => {
                    if ring.len() < SMALL_CAPACITY_THRESHOLD {
                        ring.insert(idx, (key, value));
                    } else {
                        let mut map: BTreeMap<K, V> = std::mem::take(ring).into_iter().collect();
                        map.insert(key, value);
                        *self = Self::Large(map);
                    }
                    None
                }
            },
            Self::Large(map) => map.insert(key, value),
        }
    }
}

pub struct DropVal8<const N: usize>(pub [u64; N]);
impl<const N: usize> Drop for DropVal8<N> {
    #[inline(always)]
    fn drop(&mut self) {
        if N > 0 && self.0[0] != 0 { ext_sink(self.0[0]); }
        if N > 1 && self.0[1] != 0 { ext_sink(self.0[1]); }
        if N > 2 && self.0[2] != 0 { ext_sink(self.0[2]); }
    }
}

pub struct DropVal4<const N: usize>(pub [u32; N]);
impl<const N: usize> Drop for DropVal4<N> {
    #[inline(always)]
    fn drop(&mut self) {
        if N > 0 && self.0[0] != 0 { ext_sink(self.0[0] as u64); }
        if N > 1 && self.0[1] != 0 { ext_sink(self.0[1] as u64); }
        if N > 2 && self.0[2] != 0 { ext_sink(self.0[2] as u64); }
    }
}

pub trait Erased {}
impl<T> Erased for T {}

#[inline(never)] fn erase<T: 'static>(v: T) -> Box<dyn Erased> { Box::new(v) }
#[inline(never)] fn it_a<K, V>(it: btree_map::IntoIter<K, V>) { drop(it); }
#[inline(never)] fn it_b<K, V>(it: btree_map::IntoIter<K, V>) { drop(it); }
#[inline(never)] fn vd_a<T>(v: VecDeque<T>) { drop(v); }
#[inline(never)] fn vd_b<T>(v: VecDeque<T>) { drop(v); }

#[inline(never)] fn t_rmp_in<K: 'static, V: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((it_a::<K, V> as *const () as usize, it_b::<K, V> as *const () as usize));
    items.push(erase(Result::<L1Map<K, V>, rmp_serde::decode::Error>::Ok(L1Map::new())));
}
#[inline(never)] fn t_rmp_in_vd<K: 'static, V: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((it_a::<K, V> as *const () as usize, it_b::<K, V> as *const () as usize,
               vd_a::<(K, V)> as *const () as usize, vd_b::<(K, V)> as *const () as usize));
    items.push(erase(Result::<L1Map<K, V>, rmp_serde::decode::Error>::Ok(L1Map::new())));
}
#[inline(never)] fn t_rmp_out<K: 'static, V: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    items.push(erase(Result::<L1Map<K, V>, rmp_serde::decode::Error>::Ok(L1Map::new())));
    items.push(erase(Option::<L1Map<K, V>>::None));
}
#[inline(never)] fn t_json_in<K: 'static, V: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((it_a::<K, V> as *const () as usize, it_b::<K, V> as *const () as usize));
    items.push(erase(Result::<L1Map<K, V>, serde_json::Error>::Ok(L1Map::new())));
}
#[inline(never)] fn t_json_in_vd<K: 'static, V: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((it_a::<K, V> as *const () as usize, it_b::<K, V> as *const () as usize,
               vd_a::<(K, V)> as *const () as usize, vd_b::<(K, V)> as *const () as usize));
    items.push(erase(Result::<L1Map<K, V>, serde_json::Error>::Ok(L1Map::new())));
}
#[inline(never)] fn t_json_out<K: 'static, V: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    items.push(erase(Result::<L1Map<K, V>, serde_json::Error>::Ok(L1Map::new())));
    items.push(erase(Option::<L1Map<K, V>>::None));
}
#[inline(never)] fn t_opt_in<K: 'static, V: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((it_a::<K, V> as *const () as usize, it_b::<K, V> as *const () as usize));
    items.push(erase(Option::<L1Map<K, V>>::None));
}
#[inline(never)] fn t_tup8_in<K: 'static, V: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((it_a::<K, V> as *const () as usize, it_b::<K, V> as *const () as usize));
    items.push(erase((0u64, L1Map::<K, V>::new())));
}
#[inline(never)] fn t_tup20_in<K: 'static, V: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((it_a::<K, V> as *const () as usize, it_b::<K, V> as *const () as usize));
    items.push(erase(([0u8; 20], L1Map::<K, V>::new())));
}
#[inline(never)] fn t_drop_out_vd<K: 'static, V: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((it_a::<K, V> as *const () as usize, it_b::<K, V> as *const () as usize,
               vd_a::<(K, V)> as *const () as usize, vd_b::<(K, V)> as *const () as usize));
    items.push(erase(L1Map::<K, V>::new()));
}

#[allow(dead_code)] struct W14([u8; 20]);
#[allow(dead_code)] struct W15([u8; 21]);
#[allow(dead_code)] struct W17([u8; 24]);
#[allow(dead_code)] struct W21([u8; 33]);
#[allow(dead_code)] struct W23([u8; 40]);
#[allow(dead_code)] struct W40([u32; 4]);
#[allow(dead_code)] struct W48([u32; 12]);
#[allow(dead_code)] struct W56([u32; 24]);
#[allow(dead_code)] struct W58([u32; 28]);
#[allow(dead_code)] struct W68([u64; 7]);
#[allow(dead_code)] struct W74([u64; 13]);
#[allow(dead_code)] struct W104([u8; 22]);
#[allow(dead_code)] struct W112([u8; 41]);
#[allow(dead_code)] struct W159([u64; 10]);
#[allow(dead_code)] struct W171([u128; 1]);
#[allow(dead_code)] struct W192([u8; 22]);
#[allow(dead_code)] struct W200([u8; 41]);
#[allow(dead_code)] struct W204([u8; 56]);
#[allow(dead_code)] struct W215([u32; 3]);
#[allow(dead_code)] struct W217([u32; 5]);
#[allow(dead_code)] struct W218([u32; 6]);
#[allow(dead_code)] struct W222([u32; 10]);
#[allow(dead_code)] struct W246([u64; 9]);
#[allow(dead_code)] struct W247([u64; 10]);
#[allow(dead_code)] struct W250([u64; 13]);
#[allow(dead_code)] struct W259([u128; 1]);
#[allow(dead_code)] struct W260([u128; 2]);
#[allow(dead_code)] struct W261([u128; 3]);
#[allow(dead_code)] struct W279([u8; 21]);
#[allow(dead_code)] struct W285([u8; 33]);
#[allow(dead_code)] struct W290([u8; 48]);
#[allow(dead_code)] struct W293([u8; 64]);
#[allow(dead_code)] struct W314([u32; 14]);
#[allow(dead_code)] struct W348([u128; 2]);
#[allow(dead_code)] struct W388([u16; 12]);
#[allow(dead_code)] struct W398([u32; 10]);
#[allow(dead_code)] struct W410([u32; 28]);
#[allow(dead_code)] struct W419([u64; 6]);
#[allow(dead_code)] struct W505([u64; 4]);
#[allow(dead_code)] struct W512([u64; 11]);
#[allow(dead_code)] struct W574([u32; 10]);
#[allow(dead_code)] struct W592([u64; 3]);
#[allow(dead_code)] struct W635(());
#[allow(dead_code)] struct W636(());
#[allow(dead_code)] struct W641(());
#[allow(dead_code)] struct W645(());
#[allow(dead_code)] struct W646(());
#[allow(dead_code)] struct W651(());
#[allow(dead_code)] struct W656(());
#[allow(dead_code)] struct W661(());
#[allow(dead_code)] struct W675(());
#[allow(dead_code)] struct W676(());
#[allow(dead_code)] struct W681(());
#[allow(dead_code)] struct WK20_1([u8; 20]);
#[allow(dead_code)] struct WK20_2([u8; 20]);
#[allow(dead_code)] struct WK20_3([u8; 20]);

#[inline(never)]
pub fn run_all() {
    let mut items: Vec<Box<dyn Erased>> = Vec::new();
    t_rmp_in::<W14, ()>(&mut items);
    t_rmp_in::<W15, ()>(&mut items);
    t_rmp_in::<W17, ()>(&mut items);
    t_rmp_in::<W21, ()>(&mut items);
    t_rmp_in::<W23, ()>(&mut items);
    t_rmp_in::<W40, ()>(&mut items);
    t_rmp_in::<W48, ()>(&mut items);
    t_rmp_in::<W56, ()>(&mut items);
    t_rmp_in::<W58, ()>(&mut items);
    t_rmp_in::<W68, ()>(&mut items);
    t_rmp_in::<W74, ()>(&mut items);
    t_rmp_out::<W104, ()>(&mut items);
    t_rmp_out::<W112, ()>(&mut items);
    t_rmp_out::<W159, ()>(&mut items);
    t_rmp_out::<W171, ()>(&mut items);
    t_json_in::<W192, ()>(&mut items);
    t_json_in::<W200, ()>(&mut items);
    t_json_in::<W204, ()>(&mut items);
    t_json_in::<W215, ()>(&mut items);
    t_json_in::<W217, ()>(&mut items);
    t_json_in::<W218, ()>(&mut items);
    t_json_in::<W222, ()>(&mut items);
    t_json_in::<W246, ()>(&mut items);
    t_json_in::<W247, ()>(&mut items);
    t_json_in::<W250, ()>(&mut items);
    t_json_in::<W259, ()>(&mut items);
    t_json_in::<W260, ()>(&mut items);
    t_json_in::<W261, ()>(&mut items);
    t_json_out::<W279, ()>(&mut items);
    t_json_out::<W285, ()>(&mut items);
    t_json_out::<W290, ()>(&mut items);
    t_json_out::<W293, ()>(&mut items);
    t_json_out::<W314, ()>(&mut items);
    t_json_out::<W348, ()>(&mut items);
    t_opt_in::<W388, ()>(&mut items);
    t_opt_in::<W398, ()>(&mut items);
    t_opt_in::<W410, ()>(&mut items);
    t_opt_in::<W419, ()>(&mut items);
    t_tup8_in::<W505, ()>(&mut items);
    t_tup8_in::<W512, ()>(&mut items);
    t_tup20_in::<W574, ()>(&mut items);
    t_tup20_in::<W592, ()>(&mut items);
    t_rmp_in_vd::<W635, DropVal8<4>>(&mut items);
    t_json_in_vd::<W636, DropVal8<4>>(&mut items);
    t_json_in_vd::<W641, DropVal8<5>>(&mut items);
    t_rmp_in_vd::<W645, DropVal8<6>>(&mut items);
    t_json_in_vd::<W646, DropVal8<6>>(&mut items);
    t_json_in_vd::<W651, DropVal8<7>>(&mut items);
    t_json_in_vd::<W656, DropVal8<8>>(&mut items);
    t_json_in_vd::<W661, DropVal8<9>>(&mut items);
    t_rmp_in_vd::<W675, DropVal8<12>>(&mut items);
    t_json_in_vd::<W676, DropVal8<12>>(&mut items);
    t_json_in_vd::<W681, DropVal8<13>>(&mut items);
    t_drop_out_vd::<WK20_1, DropVal8<14>>(&mut items);
    t_drop_out_vd::<WK20_2, DropVal8<16>>(&mut items);
    t_drop_out_vd::<WK20_3, DropVal8<20>>(&mut items);
    items.push(erase((String::new(), L1Map::<[u64; 2], ()>::new())));
    items.push(erase(Arc::new(L1Map::<[u64; 2], ()>::new())));
    items.push(erase(Option::<L1Map<[u64; 2], ()>>::None));
    items.push(erase((String::new(), L1Map::<[u64; 3], ()>::new())));
    items.push(erase(Arc::new(L1Map::<[u64; 3], ()>::new())));
    items.push(erase(Option::<L1Map<[u64; 3], ()>>::None));
    items.push(erase((String::new(), L1Map::<[u64; 4], ()>::new())));
    items.push(erase(Arc::new(L1Map::<[u64; 4], ()>::new())));
    items.push(erase(Option::<L1Map<[u64; 4], ()>>::None));
    items.push(erase((String::new(), L1Map::<[u64; 5], ()>::new())));
    items.push(erase(Arc::new(L1Map::<[u64; 5], ()>::new())));
    items.push(erase(Option::<L1Map<[u64; 5], ()>>::None));
    items.push(erase((String::new(), L1Map::<[u64; 6], ()>::new())));
    items.push(erase(Arc::new(L1Map::<[u64; 6], ()>::new())));
    items.push(erase(Option::<L1Map<[u64; 6], ()>>::None));
    items.push(erase((String::new(), L1Map::<[u32; 4], ()>::new())));
    items.push(erase(Arc::new(L1Map::<[u32; 4], ()>::new())));
    items.push(erase(Option::<L1Map<[u32; 4], ()>>::None));
    items.push(erase((String::new(), L1Map::<[u32; 6], ()>::new())));
    items.push(erase(Arc::new(L1Map::<[u32; 6], ()>::new())));
    items.push(erase(Option::<L1Map<[u32; 6], ()>>::None));
    items.push(erase((String::new(), L1Map::<[u32; 8], ()>::new())));
    items.push(erase(Arc::new(L1Map::<[u32; 8], ()>::new())));
    items.push(erase(Option::<L1Map<[u32; 8], ()>>::None));
    black_box(items);
}

/// Part 06: the same templates with the address of the io::Error destructor taken in the caller unit.
#[inline(never)] fn p_rmp_in_vd<K: 'static, V: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((it_a::<K, V> as *const () as usize, it_b::<K, V> as *const () as usize,
               vd_a::<(K, V)> as *const () as usize, vd_b::<(K, V)> as *const () as usize,
               core::ptr::drop_in_place::<std::io::Error> as *const () as usize));
    items.push(erase(Result::<L1Map<K, V>, rmp_serde::decode::Error>::Ok(L1Map::new())));
}
#[inline(never)] fn p_rmp_in<K: 'static, V: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((it_a::<K, V> as *const () as usize, it_b::<K, V> as *const () as usize,
               core::ptr::drop_in_place::<std::io::Error> as *const () as usize));
    items.push(erase(Result::<L1Map<K, V>, rmp_serde::decode::Error>::Ok(L1Map::new())));
}
pub fn run_p06() {
    let mut items: Vec<Box<dyn Erased>> = Vec::new();
    p_rmp_in_vd::<(), DropVal8<1>>(&mut items);
    p_rmp_in::<(), DropVal8<1>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<1>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<2>>(&mut items);
    p_rmp_in::<(), DropVal8<2>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<2>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<3>>(&mut items);
    p_rmp_in::<(), DropVal8<3>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<3>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<4>>(&mut items);
    p_rmp_in::<(), DropVal8<4>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<4>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<5>>(&mut items);
    p_rmp_in::<(), DropVal8<5>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<5>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<6>>(&mut items);
    p_rmp_in::<(), DropVal8<6>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<6>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<7>>(&mut items);
    p_rmp_in::<(), DropVal8<7>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<7>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<8>>(&mut items);
    p_rmp_in::<(), DropVal8<8>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<8>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<9>>(&mut items);
    p_rmp_in::<(), DropVal8<9>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<9>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<10>>(&mut items);
    p_rmp_in::<(), DropVal8<10>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<10>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<11>>(&mut items);
    p_rmp_in::<(), DropVal8<11>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<11>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<12>>(&mut items);
    p_rmp_in::<(), DropVal8<12>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<12>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<13>>(&mut items);
    p_rmp_in::<(), DropVal8<13>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<13>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<14>>(&mut items);
    p_rmp_in::<(), DropVal8<14>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<14>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<15>>(&mut items);
    p_rmp_in::<(), DropVal8<15>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<15>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<16>>(&mut items);
    p_rmp_in::<(), DropVal8<16>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<16>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<17>>(&mut items);
    p_rmp_in::<(), DropVal8<17>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<17>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<18>>(&mut items);
    p_rmp_in::<(), DropVal8<18>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<18>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<19>>(&mut items);
    p_rmp_in::<(), DropVal8<19>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<19>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<20>>(&mut items);
    p_rmp_in::<(), DropVal8<20>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<20>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<21>>(&mut items);
    p_rmp_in::<(), DropVal8<21>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<21>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<22>>(&mut items);
    p_rmp_in::<(), DropVal8<22>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<22>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<23>>(&mut items);
    p_rmp_in::<(), DropVal8<23>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<23>>(&mut items);
    p_rmp_in_vd::<(), DropVal8<24>>(&mut items);
    p_rmp_in::<(), DropVal8<24>>(&mut items);
    p_rmp_in_vd::<(), DropVal4<24>>(&mut items);
    black_box(&items);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn result_niche_layout_matches_node115() {
        // VecDeque cap niche packs L1Map (32 B), Option<L1Map> (32 B),
        // Result<L1Map, serde_json::Error> (32 B), and Result<L1Map, rmp_serde::decode::Error> (40 B).
        assert_eq!(size_of::<L1Map<u64, ()>>(), 32);
        assert_eq!(size_of::<Option<L1Map<u64, ()>>>(), 32);
        assert_eq!(size_of::<Result<L1Map<u64, ()>, serde_json::Error>>(), 32);
        assert_eq!(size_of::<Result<L1Map<u64, ()>, rmp_serde::decode::Error>>(), 40);
    }

    #[test]
    fn small_to_large_upgrade_and_drop() {
        let mut m: L1Map<u64, u64> = L1Map::new();
        for i in 0..=SMALL_CAPACITY_THRESHOLD as u64 {
            assert_eq!(m.insert(i, i * 2), None);
        }
        assert!(m.is_large());
        assert_eq!(m.len(), SMALL_CAPACITY_THRESHOLD + 1);
        let res: Result<L1Map<u64, u64>, serde_json::Error> = Ok(m);
        assert!(res.is_ok());
        drop(res);
    }

    #[test]
    fn all_wave2_vtables_construct_and_drop_cleanly() {
        run_all();
    }
}
