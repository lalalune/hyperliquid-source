#![forbid(unsafe_code)]
//! Clean-room `L1Map` and `SideMap<L1Map>` (`[L1Map; 2]`) drop templates for
//! Linux x86-64 node #115 (`base/src/l1_map.rs`, `base/src/side_map.rs`, issue #3906).

use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};

static SINK: AtomicU64 = AtomicU64::new(0);

#[inline(never)]
fn ext_sink(x: u64) {
    SINK.fetch_add(x, Ordering::Relaxed);
    if black_box(x) == 0x1234 {
        panic!("sink");
    }
}

/// First-party `base/src/l1_map.rs` hybrid small-deque / large-btree map layout.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub const fn new() -> Self {
        Self::Small(VecDeque::new())
    }
}

impl<K, V> Default for L1Map<K, V> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

pub struct B<const N: usize>(pub [u8; N]);
pub struct Q<const N: usize>(pub [u64; N]);
pub struct U4<const N: usize>(pub [u32; N]);

/// Non-Copy drop payload with outlined Drop (produces both-outlined BTreeMap/VecDeque drops).
pub struct D<const N: usize>(pub [u64; N]);
impl<const N: usize> Drop for D<N> {
    #[inline(never)]
    fn drop(&mut self) {
        if N > 0 && self.0[0] != 0 {
            ext_sink(self.0[0]);
        }
    }
}

/// Non-Copy drop payload with inline(always) single-sink Drop.
pub struct DI<const N: usize>(pub [u64; N]);
impl<const N: usize> Drop for DI<N> {
    #[inline(always)]
    fn drop(&mut self) {
        if N > 0 && self.0[0] != 0 {
            ext_sink(self.0[0]);
        }
    }
}

/// Non-Copy drop payload with inline(always) 3-word Drop (for larger element strides).
pub struct D8<const N: usize>(pub [u64; N]);
impl<const N: usize> Drop for D8<N> {
    #[inline(always)]
    fn drop(&mut self) {
        if N > 0 && self.0[0] != 0 {
            ext_sink(self.0[0]);
        }
        if N > 1 && self.0[1] != 0 {
            ext_sink(self.0[1]);
        }
        if N > 2 && self.0[2] != 0 {
            ext_sink(self.0[2]);
        }
    }
}

pub trait Erased {}
impl<T> Erased for T {}

#[inline(never)]
fn erase<T: 'static>(v: T) -> Box<dyn Erased> {
    Box::new(v)
}

#[inline(never)]
fn it_a<K, V>(it: btree_map::IntoIter<K, V>) {
    drop(it);
}
#[inline(never)]
fn it_b<K, V>(it: btree_map::IntoIter<K, V>) {
    drop(it);
}
#[inline(never)]
fn vd_a<T>(v: VecDeque<T>) {
    drop(v);
}
#[inline(never)]
fn vd_b<T>(v: VecDeque<T>) {
    drop(v);
}
#[inline(never)]
fn bt_a<K, V>(b: BTreeMap<K, V>) {
    drop(b);
}
#[inline(never)]
fn bt_b<K, V>(b: BTreeMap<K, V>) {
    drop(b);
}

#[inline(never)]
fn f_copy_rmp<K: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((it_a::<K, ()> as *const () as usize, it_b::<K, ()> as *const () as usize));
    items.push(erase(Result::<L1Map<K, ()>, rmp_serde::decode::Error>::Ok(L1Map::new())));
}

#[inline(never)]
fn f_copy_json<K: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((it_a::<K, ()> as *const () as usize, it_b::<K, ()> as *const () as usize));
    items.push(erase(Result::<L1Map<K, ()>, serde_json::Error>::Ok(L1Map::new())));
}

#[inline(never)]
fn f_di_rmp<K: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((
        it_a::<K, DI<1>> as *const () as usize,
        it_b::<K, DI<1>> as *const () as usize,
        vd_a::<(K, DI<1>)> as *const () as usize,
        vd_b::<(K, DI<1>)> as *const () as usize,
    ));
    items.push(erase(Result::<L1Map<K, DI<1>>, rmp_serde::decode::Error>::Ok(L1Map::new())));
}

#[inline(never)]
fn f_di_json<K: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((
        it_a::<K, DI<1>> as *const () as usize,
        it_b::<K, DI<1>> as *const () as usize,
        vd_a::<(K, DI<1>)> as *const () as usize,
        vd_b::<(K, DI<1>)> as *const () as usize,
    ));
    items.push(erase(Result::<L1Map<K, DI<1>>, serde_json::Error>::Ok(L1Map::new())));
}

#[inline(never)]
fn f_di_bare<K: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((
        it_a::<K, DI<1>> as *const () as usize,
        it_b::<K, DI<1>> as *const () as usize,
        vd_a::<(K, DI<1>)> as *const () as usize,
        vd_b::<(K, DI<1>)> as *const () as usize,
    ));
    items.push(erase(L1Map::<K, DI<1>>::new()));
}

#[inline(never)]
fn f_d8_rmp<const N: usize>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((
        it_a::<(), D8<N>> as *const () as usize,
        it_b::<(), D8<N>> as *const () as usize,
        vd_a::<((), D8<N>)> as *const () as usize,
        vd_b::<((), D8<N>)> as *const () as usize,
    ));
    items.push(erase(Result::<L1Map<(), D8<N>>, rmp_serde::decode::Error>::Ok(L1Map::new())));
}

#[inline(never)]
fn f_d8_json<const N: usize>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((
        it_a::<(), D8<N>> as *const () as usize,
        it_b::<(), D8<N>> as *const () as usize,
        vd_a::<((), D8<N>)> as *const () as usize,
        vd_b::<((), D8<N>)> as *const () as usize,
    ));
    items.push(erase(Result::<L1Map<(), D8<N>>, serde_json::Error>::Ok(L1Map::new())));
}

#[inline(never)]
fn f_d8_bare<const N: usize>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((
        it_a::<(), D8<N>> as *const () as usize,
        it_b::<(), D8<N>> as *const () as usize,
        vd_a::<((), D8<N>)> as *const () as usize,
        vd_b::<((), D8<N>)> as *const () as usize,
    ));
    items.push(erase(L1Map::<(), D8<N>>::new()));
}

#[inline(never)]
fn f_out_rmp<K: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((
        bt_a::<K, D<1>> as *const () as usize,
        bt_b::<K, D<1>> as *const () as usize,
        vd_a::<(K, D<1>)> as *const () as usize,
        vd_b::<(K, D<1>)> as *const () as usize,
    ));
    items.push(erase(Result::<L1Map<K, D<1>>, rmp_serde::decode::Error>::Ok(L1Map::new())));
}

#[inline(never)]
fn f_out_json<K: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((
        bt_a::<K, D<1>> as *const () as usize,
        bt_b::<K, D<1>> as *const () as usize,
        vd_a::<(K, D<1>)> as *const () as usize,
        vd_b::<(K, D<1>)> as *const () as usize,
    ));
    items.push(erase(Result::<L1Map<K, D<1>>, serde_json::Error>::Ok(L1Map::new())));
}

#[inline(never)]
fn f_str_k_rmp<V: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((it_a::<String, V> as *const () as usize, it_b::<String, V> as *const () as usize));
    items.push(erase(Result::<L1Map<String, V>, rmp_serde::decode::Error>::Ok(L1Map::new())));
}

#[inline(never)]
fn f_vec_rmp<K: 'static, E: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((it_a::<K, Vec<E>> as *const () as usize, it_b::<K, Vec<E>> as *const () as usize));
    items.push(erase(Result::<L1Map<K, Vec<E>>, rmp_serde::decode::Error>::Ok(L1Map::new())));
}

#[inline(never)]
fn f_side_out<K: 'static>(items: &mut Vec<Box<dyn Erased>>) {
    black_box((
        bt_a::<K, D<1>> as *const () as usize,
        bt_b::<K, D<1>> as *const () as usize,
        vd_a::<(K, D<1>)> as *const () as usize,
        vd_b::<(K, D<1>)> as *const () as usize,
    ));
    items.push(erase([L1Map::<K, D<1>>::new(), L1Map::<K, D<1>>::new()]));
}

pub fn run_all() {
    let mut items: Vec<Box<dyn Erased>> = Vec::new();

    // 1. Result<L1Map<String / K, V / Vec<E>>, rmp_serde::decode::Error> (564 / 580 / 584 B)
    f_str_k_rmp::<B<4>>(&mut items);
    f_str_k_rmp::<Q<3>>(&mut items);
    f_vec_rmp::<Q<1>, u64>(&mut items);
    f_vec_rmp::<Q<3>, u8>(&mut items);

    // 2. Bare L1Map<K, DI<1>> and L1Map<(), D8<21>> (116 / 200 B)
    f_di_bare::<Q<16>>(&mut items);
    f_d8_bare::<21>(&mut items);

    // 3. Result<L1Map<K, D<1>>, rmp_serde/serde_json::Error> (both-outlined: 174 / 176 / 196 / 204 B)
    f_out_rmp::<U4<15>>(&mut items);
    f_out_rmp::<Q<25>>(&mut items);
    f_out_rmp::<Q<27>>(&mut items);
    f_out_rmp::<Q<33>>(&mut items);
    f_out_json::<Q<16>>(&mut items);
    f_out_json::<U4<49>>(&mut items);
    f_out_json::<Q<33>>(&mut items);

    // 4. Result<L1Map<K, DI<1>>, rmp_serde/serde_json::Error> (168 / 174 / 176 / 196 B)
    f_di_rmp::<Q<4>>(&mut items);
    f_di_rmp::<Q<20>>(&mut items);
    f_di_rmp::<U4<23>>(&mut items);
    f_di_rmp::<U4<37>>(&mut items);
    f_di_json::<Q<20>>(&mut items);
    f_di_json::<Q<37>>(&mut items);

    // 5. Result<L1Map<(), D8<N>>, rmp_serde/serde_json::Error> (268 / 276 / 300 B)
    f_d8_rmp::<17>(&mut items);
    f_d8_rmp::<21>(&mut items);
    f_d8_json::<19>(&mut items);

    // 6. Result<L1Map<Q<23>, ()>, rmp_serde/serde_json::Error> (235 / 294 B)
    f_copy_rmp::<Q<23>>(&mut items);
    f_copy_json::<Q<23>>(&mut items);

    // 7. SideMap<L1Map<Q<16>, D<1>>> = [L1Map<Q<16>, D<1>>; 2] (254 B)
    f_side_out::<Q<16>>(&mut items);

    black_box(items);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, size_of};

    #[test]
    fn l1map_and_sidemap_layout_match_node115() {
        assert_eq!(size_of::<L1Map<u64, u64>>(), 32);
        assert_eq!(align_of::<L1Map<u64, u64>>(), 8);
        assert_eq!(size_of::<[L1Map<Q<16>, D<1>>; 2]>(), 64);
        assert_eq!(size_of::<((), D8<17>)>(), 136);
        assert_eq!(size_of::<((), D8<19>)>(), 152);
        assert_eq!(size_of::<((), D8<21>)>(), 168);
        assert_eq!(size_of::<(Q<3>, Vec<u8>)>(), 48);
    }

    #[test]
    fn result_niche_and_explicit_tag_layouts() {
        assert_eq!(size_of::<Result<L1Map<Q<23>, ()>, serde_json::Error>>(), 32);
        assert_eq!(size_of::<Result<L1Map<Q<23>, ()>, rmp_serde::decode::Error>>(), 40);
        assert_eq!(size_of::<Result<L1Map<String, B<4>>, rmp_serde::decode::Error>>(), 40);
    }

    #[test]
    fn drop_semantics_fire_for_small_and_large_variants() {
        let before = SINK.load(Ordering::Relaxed);
        {
            let mut small: VecDeque<((), D8<17>)> = VecDeque::new();
            let mut arr = [0u64; 17];
            arr[0] = 7;
            arr[1] = 11;
            small.push_back(((), D8(arr)));
            let m = L1Map::Small(small);
            drop(m);
        }
        {
            let mut large: BTreeMap<u64, D<1>> = BTreeMap::new();
            large.insert(1, D([5]));
            let m = L1Map::Large(large);
            drop(m);
        }
        let after = SINK.load(Ordering::Relaxed);
        assert_eq!(after - before, 23);
    }

    #[test]
    fn run_all_instantiates_and_drops_cleanly() {
        run_all();
    }
}
