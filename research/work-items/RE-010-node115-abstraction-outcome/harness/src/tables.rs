//! Other tables: they only give the code of `indexmap` enough weight to stay a codegen unit of its own.
use indexmap::IndexMap;
use std::hint::black_box;
macro_rules! tables { ($($name:ident $n:expr),*) => {
    $( #[inline(never)] pub fn $name(m: &mut IndexMap<[u8; $n], [u64; $n]>, k: [u8; $n]) -> usize { *m.entry(k).or_default() = [2; $n]; m.insert(k, [1; $n]); if m.get(&k).is_some() { m.swap_remove(&k); } m.shift_remove(&k); m.sort_keys(); m.len() } )*
    pub fn all() { $( black_box($name as fn(&mut _, _) -> usize); )* }
} }
tables!(a 3, b 5, c 7, d 9, e 11, f 13, g 15, h 17);
