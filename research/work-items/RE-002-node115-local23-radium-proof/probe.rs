use bitvec::{order::Lsb0, slice::BitSlice};
use core::{cell::Cell, sync::atomic::AtomicUsize};

macro_rules! probe {
    ($name:ident, $storage:ty) => {
        #[no_mangle]
        pub fn $name(bits: &mut BitSlice<$storage, Lsb0>, index: usize) {
            bits.fill(false);
            bits.set(index, true);
        }
    };
}
probe!(plain, usize);
probe!(cell, Cell<usize>);
probe!(atomic, AtomicUsize);
probe!(narrow, u32);
probe!(alias, bitvec::access::BitSafeUsize);
