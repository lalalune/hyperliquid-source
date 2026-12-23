// SPDX-License-Identifier: MIT
#![no_main]
extern crate alloc;
macro_rules! module {
    ($name:ident, $entry:ident, $id:literal) => {
        pub mod $name {
            use alloc::collections::{VecDeque, vec_deque::Iter};
            pub struct Row(pub [u64; 7]);

            #[inline(never)]
            #[export_name = concat!("walk", stringify!($name))]
            pub fn walk(q: &VecDeque<Row>) -> Iter<'_, Row> {
                q.iter()
            }

            #[no_mangle]
            pub fn $entry(q: &VecDeque<Row>) -> (Iter<'_, Row>, u8) {
                (walk(q), $id)
            }
        }
    }
}
module!(a, view0, 0);
module!(b, view1, 1);
module!(c, view2, 2);
module!(d, view3, 3);
