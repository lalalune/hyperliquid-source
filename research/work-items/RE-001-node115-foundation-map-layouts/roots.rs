//! Layout witnesses for node #115. Only the production Entry methods are compared.
#![forbid(unsafe_code)]
use node115_base::l1_map::Entry;

macro_rules! layout {
    ($module:ident, $key:ty, $value:ty) => {
        pub mod $module {
            use super::*;
            type En = Entry<'static, $key, $value>;
            pub static DEFAULT: fn(En) -> &'static mut $value = En::or_default;
            pub static INSERT: fn(En, $value) -> &'static mut $value = En::or_insert;
        }
    };
}

#[derive(Default)]
pub enum Tagged {
    First([u64; 4]),
    Second([u64; 4]),
    #[default]
    Empty,
}

layout!(i_kfloat, [u8; 20], f64);
layout!(i_kniche, ([u8; 20], bool), u64);
layout!(i_kpair, [u8; 20], Option<(bool, u8)>);
layout!(i_kbool, [u8; 20], Option<(bool, bool)>);
layout!(i_ktag, u64, [Tagged; 2]);
layout!(i_ktuple, u64, (Tagged, Tagged));
layout!(i_koption, u64, [Option<Option<[u64; 4]>>; 2]);
layout!(i_klazy, [u8; 20], [u64; 3]);

#[repr(C)]
pub struct Input<'a> {
    pub context: [u64; 2],
    pub value: &'a u64,
}

impl Input<'_> {
    fn row(self) -> [u64; 3] {
        [0, 0, *self.value]
    }
}

// Force the complete closure environment into the addressable method's ABI.
#[inline(never)]
pub fn retain(input: Input<'_>) {
    type En = Entry<'static, [u8; 20], [u64; 3]>;
    fn force<F: FnOnce() -> [u64; 3]>(_: F) {
        std::hint::black_box(En::or_insert_with::<F> as fn(En, F) -> &'static mut [u64; 3]);
    }
    force(move || input.row());
}
