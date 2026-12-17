#![no_std]
extern crate alloc;
use alloc::collections::btree_map::Iter;
type K = [u64; 2];
type V = [u64; 4];
#[no_mangle]
pub static ADVANCE: fn(&mut Iter<'static, K, V>) -> Option<(&'static K, &'static V)> = Iter::next;
