#![forbid(unsafe_code)]
use dep::{keep_btree_small, keep_tag0_box};
use std::any::Any;
use std::collections::{btree_map, BTreeMap};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// 2. EnumVecUnw248 (4x206 B = 824 B) & EnumVecUnw200 (4x206 B = 824 B)
pub struct Unw248(pub [u64; 31]);
impl Drop for Unw248 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
pub enum EnumVecUnw248 {
    V(Vec<Unw248>),
    U1,
    U2,
}

pub struct Unw200(pub [u64; 25]);
impl Drop for Unw200 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
pub enum EnumVecUnw200 {
    V(Vec<Unw200>),
    U1,
    U2,
}

// 3. Vec48OrBTree (7x202 B = 1,414 B)
pub struct Unw48 {
    pub s: [String; 2],
}
impl Drop for Unw48 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
pub struct BTreeValA(pub [String; 3]);
pub enum Vec48OrBTree {
    Small(Vec<Unw48>, u64),
    Large(BTreeMap<u64, BTreeValA>),
}

// 4. Vec304OrBTree (4x200 B = 800 B)
pub struct Unw304 {
    pub s: [String; 12],
    pub pad: [u64; 2],
}
impl Drop for Unw304 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
pub struct BTreeValB(pub [String; 3]);
pub enum Vec304OrBTree {
    Small(Vec<Unw304>, u64),
    Large(BTreeMap<u64, BTreeValB>),
}

// 5. Str2Vec168Str (3x297 B = 891 B)
pub struct Unw168(pub [u64; 21]);
impl Drop for Unw168 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
#[repr(C)]
pub struct Str2Vec168Str {
    pub s1: String,
    pub s2: String,
    pub v: Vec<Unw168>,
    pub s3: String,
}

// 6. OptPairUnw176Vec248 (2x249 B = 498 B) & OptPairUnw176Vec200 (2x249 B = 498 B)
pub struct Unw176 {
    pub v: Vec<()>,
    pub pad: [u64; 19],
}
impl Drop for Unw176 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
#[repr(C)]
pub struct PairUnw176Vec248 {
    pub a: Unw176,
    pub b: EnumVecUnw248,
}
pub struct OptPairUnw176Vec248(pub Option<PairUnw176Vec248>);

#[repr(C)]
pub struct PairUnw176Vec200 {
    pub a: Unw176,
    pub b: EnumVecUnw200,
}
pub struct OptPairUnw176Vec200(pub Option<PairUnw176Vec200>);

// 7. Vec40OrBTreeOptVec24 (4x322 B = 1,288 B)
pub struct Unw40 {
    pub s: String,
    pub pad: [u64; 2],
}
impl Drop for Unw40 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
#[repr(C)]
pub struct Val32 {
    pub v: Option<Vec<[u64; 3]>>,
    pub pad: u64,
}
pub enum Vec40OrBTreeOptVec24 {
    Small(Vec<Unw40>, u64),
    Large(BTreeMap<u64, Val32>),
}

#[inline(never)] pub fn keep_enum_vec248(x: EnumVecUnw248) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_enum_vec200(x: EnumVecUnw200) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_vec48_btree(x: Vec48OrBTree) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_box_slice48(x: Box<[Unw48]>) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_vec48_b(x: Vec<Unw48>) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_it_a(x: btree_map::IntoIter<u64, BTreeValA>) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_vec304_btree(x: Vec304OrBTree) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_box_slice304(x: Box<[Unw304]>) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_vec304_b(x: Vec<Unw304>) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_it_b(x: btree_map::IntoIter<u64, BTreeValB>) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_str2_vec168_str(x: Str2Vec168Str) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_opt_pair176_248(x: OptPairUnw176Vec248) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_opt_pair176_200(x: OptPairUnw176Vec200) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_vec40_btree(x: Vec40OrBTreeOptVec24) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_box_slice40(x: Box<[Unw40]>) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_vec40_b(x: Vec<Unw40>) -> Box<dyn Any> { Box::new(x) }

fn main() {
    black_box(keep_tag0_box as *const () as usize);
    black_box(keep_btree_small as *const () as usize);
    black_box(keep_enum_vec248 as *const () as usize);
    black_box(keep_enum_vec200 as *const () as usize);
    black_box(keep_vec48_btree as *const () as usize);
    black_box(keep_box_slice48 as *const () as usize);
    black_box(keep_vec48_b as *const () as usize);
    black_box(keep_it_a as *const () as usize);
    black_box(keep_vec304_btree as *const () as usize);
    black_box(keep_box_slice304 as *const () as usize);
    black_box(keep_vec304_b as *const () as usize);
    black_box(keep_it_b as *const () as usize);
    black_box(keep_str2_vec168_str as *const () as usize);
    black_box(keep_opt_pair176_248 as *const () as usize);
    black_box(keep_opt_pair176_200 as *const () as usize);
    black_box(keep_vec40_btree as *const () as usize);
    black_box(keep_box_slice40 as *const () as usize);
    black_box(keep_vec40_b as *const () as usize);
}

#[cfg(test)]
mod tests {
    use super::*;
    use dep::Tag0OrOptBoxDyn;

    #[test]
    fn wave8_struct_strides_and_niche_sizes_match_target() {
        assert_eq!(std::mem::size_of::<Unw248>(), 0xf8);
        assert_eq!(std::mem::size_of::<Unw200>(), 0xc8);
        assert_eq!(std::mem::size_of::<Unw48>(), 48);
        assert_eq!(std::mem::size_of::<Unw304>(), 0x130);
        assert_eq!(std::mem::size_of::<Unw168>(), 0xa8);
        assert_eq!(std::mem::size_of::<Unw176>(), 0xb0);
        assert_eq!(std::mem::size_of::<Unw40>(), 40);
        assert_eq!(std::mem::size_of::<Val32>(), 32);
        assert_eq!(std::mem::size_of::<Vec48OrBTree>(), 32);
        assert_eq!(std::mem::size_of::<Vec304OrBTree>(), 32);
        assert_eq!(std::mem::size_of::<Vec40OrBTreeOptVec24>(), 32);
    }

    #[test]
    fn smallmap_and_boxdyn_drops_execute_all_arms() {
        drop(keep_tag0_box(Tag0OrOptBoxDyn::A(BTreeMap::new())));
        drop(keep_tag0_box(Tag0OrOptBoxDyn::B(Some(Some(Box::new(1u64))))));
        drop(keep_tag0_box(Tag0OrOptBoxDyn::Empty));
        drop(keep_vec48_btree(Vec48OrBTree::Small(vec![], 0)));
        drop(keep_vec48_btree(Vec48OrBTree::Large(BTreeMap::new())));
        drop(keep_vec304_btree(Vec304OrBTree::Small(vec![], 0)));
        drop(keep_vec304_btree(Vec304OrBTree::Large(BTreeMap::new())));
        let mut m = BTreeMap::new();
        m.insert(1, Val32 { v: Some(vec![[1, 2, 3]]), pad: 0 });
        drop(keep_vec40_btree(Vec40OrBTreeOptVec24::Large(m)));
        drop(keep_vec40_btree(Vec40OrBTreeOptVec24::Small(vec![], 0)));
    }

    #[test]
    fn unwinding_vec_and_pair_drops_execute_cleanly() {
        drop(keep_enum_vec248(EnumVecUnw248::V(vec![Unw248([0; 31])])));
        drop(keep_enum_vec248(EnumVecUnw248::U1));
        drop(keep_enum_vec200(EnumVecUnw200::V(vec![Unw200([0; 25])])));
        drop(keep_enum_vec200(EnumVecUnw200::U2));
        drop(keep_str2_vec168_str(Str2Vec168Str {
            s1: String::from("a"),
            s2: String::from("b"),
            v: vec![Unw168([0; 21])],
            s3: String::from("c"),
        }));
        drop(keep_opt_pair176_248(OptPairUnw176Vec248(Some(PairUnw176Vec248 {
            a: Unw176 { v: vec![()], pad: [0; 19] },
            b: EnumVecUnw248::V(vec![Unw248([0; 31])]),
        }))));
        drop(keep_opt_pair176_200(OptPairUnw176Vec200(None)));
    }
}
