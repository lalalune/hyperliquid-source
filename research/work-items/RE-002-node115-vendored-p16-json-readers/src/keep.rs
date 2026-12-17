//! Further users of B-tree drop glue. They decide which part stays a function of its own in #115:
//! the step of the iterator (trees) or the drop of the whole iterator (iterators).
use crate::stand_ins::Dropped;
use crate::structs::{Address, Signature, Voters};
use std::collections::{btree_map::IntoIter, BTreeMap};
use std::hint::black_box;

#[inline(never)]
fn one<K, V>(p: *mut IntoIter<K, V>) { unsafe { std::ptr::drop_in_place(p) } }
#[inline(never)]
fn two<K, V>(p: *mut [IntoIter<K, V>; 2]) { unsafe { std::ptr::drop_in_place(p) } }
#[inline(never)]
fn map<K, V>(p: *mut BTreeMap<K, V>) { unsafe { std::ptr::drop_in_place(p) } }

/// A second user of unknown_field, with a list of another length.
#[inline(never)]
pub fn fields(name: &str) -> serde_json::Error { serde::de::Error::unknown_field(name, &["x"]) }

macro_rules! keep {
    (trees {$($k:ty, $v:ty;)*} iterators {$($l:ty, $w:ty;)*}) => {
        pub fn all() {
            black_box(fields as fn(&str) -> _);
            $(black_box([one::<$k, $v> as *const (), two::<$k, $v> as *const ()]);)*
            $(black_box([one::<$l, $w> as *const (), map::<$l, $w> as *const ()]);)*
        }
    };
}
keep! {
    trees {
    u64, [u64; 5];
    (), Signature;
    [u8; 32], Signature;
    [u8; 32], ();
    u64, [u64; 8];
    Address, [u8; 21];
    Address, u64;
    Address, [u64; 2];
    } iterators {
    Address, Vec<Dropped<0x160>>;
    (), Voters<((), ()), [u8; 32], Signature>;
    (), Voters<Address, [u8; 32], Signature>;
    (), Voters<Address, [u8; 32], ()>;
    }
}
