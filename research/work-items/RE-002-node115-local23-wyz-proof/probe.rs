use bitvec::domain::{Domain, PartialElement};
use std::mem::size_of;
use wyz::comu::{Address, Const, Mut};

macro_rules! inspect {
    ($module:ident, $marker:ty, $word:ty) => {
        pub mod $module {
            use super::*;
            type D = Domain<'static, $marker, $word>;
            type A = Address<$marker, $word>;
            type E = PartialElement<'static, $marker, $word, bitvec::order::Lsb0>;

            #[export_name = concat!(stringify!($module), "_sizes")]
            pub static SIZES: [u8; 6] = [
                size_of::<A>() as u8, size_of::<Option<A>>() as u8,
                size_of::<E>() as u8, size_of::<Option<E>>() as u8,
                size_of::<D>() as u8, size_of::<Option<*mut $word>>() as u8,
            ];

            #[export_name = concat!(stringify!($module), "_empty")]
            pub fn empty() -> D { D::default() }

            #[export_name = concat!(stringify!($module), "_present")]
            pub fn present(a: &Option<A>) -> bool { a.is_some() }

            #[export_name = concat!(stringify!($module), "_kind")]
            pub fn kind(d: &D) -> bool { matches!(d, Domain::Region { .. }) }

            // Caller must supply a Region. Keep the field reads separate
            // from the tag check so offsets can be inspected in isolation.
            #[export_name = concat!(stringify!($module), "_edges")]
            pub unsafe fn edges(d: &D) -> (bool, bool) {
                match d {
                    Domain::Region { head, tail, .. } => (head.is_some(), tail.is_some()),
                    _ => std::hint::unreachable_unchecked(),
                }
            }

            #[export_name = concat!(stringify!($module), "_load")]
            pub fn load(d: &D) -> $word {
                match d {
                    Domain::Enclave(e) => e.load_value(),
                    _ => 0,
                }
            }
        }
    };
}
inspect!(shared, Const, usize);
inspect!(exclusive, Mut, usize);
inspect!(small, Mut, u32);
