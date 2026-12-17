// Independently authored MIT probe; only published std BTreeMap operations.
use std::collections::BTreeMap;
macro_rules! probe {
    ($module:ident, $k:expr, $v:expr) => {
        pub mod $module {
            use super::*;
            pub type K = [u8; $k];
            pub type V = [u64; $v];
            #[inline(never)]
            pub fn collect(xs: Vec<(K,V)>) -> BTreeMap<K,V> { xs.into_iter().collect() }
            #[inline(never)]
            pub fn insert(m: &mut BTreeMap<K,V>, k: K, v: V) { m.insert(k,v); }
            #[inline(never)]
            pub fn split(m: &mut BTreeMap<K,V>, k: &K) -> BTreeMap<K,V> { m.split_off(k) }
        }
    }
}
probe!(k24v64,24,8);
probe!(k32v56,32,7);
probe!(k32v64,32,8);
probe!(k32v72,32,9);
probe!(k40v64,40,8);
