//! Other users of the same B-tree iterators: they keep `btree_map::Iter::next` a separate function.
use crate::lists::{Addr, Seen};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

macro_rules! users {
    ($($n:ident $k:ty, $v:ty;)*) => {$(
        #[inline(never)]
        pub fn $n(m: &BTreeMap<$k, $v>, f: &mut dyn FnMut(&$k, &$v)) {
            let mut i = m.iter();
            while let Some((k, v)) = i.next() {
                f(k, v);
                if let Some((k, v)) = i.next() {
                    f(k, v);
                }
                if let Some((k, v)) = i.next() {
                    f(k, v);
                }
            }
        }
    )*};
}
users! { user_a Ipv4Addr, Seen; user_b Addr, Ipv4Addr; }
