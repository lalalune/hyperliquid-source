pub mod qty {
use serde::{de::{self, SeqAccess, Visitor}, Deserialize, Deserializer};
use serde::Deserialize as De;
use std::fmt;

macro_rules! nonzero_qty {
    ($m:ident, $private:ident, $public:ident) => {
        pub mod $m { use super::*;
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $private(std::num::NonZeroU64);
        impl super::$public { pub fn from_one() -> Self { Self($private(std::num::NonZeroU64::MIN)) } }
        #[inline(never)] pub fn negative<E: de::Error>(v: &i64) -> Result<u64, E> { Err(E::custom(format!("invalid value {} for {} converting to intermediate u64 when visiting i64", *v, stringify!($private)))) }
        #[inline(never)] pub fn zero<E: de::Error>(v: &u64) -> Result<$private, E> { Err(E::custom(format!("invalid value {} for {} when visiting i64", *v, stringify!($private)))) }
        impl<'de> Deserialize<'de> for $private {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $private;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str(&format!("{}{} for {}", "NonZeroU64", SUFFIX, stringify!($private)))
                    }
                    fn visit_u64<E: de::Error>(self, v: u64) -> Result<$private, E> {
                        std::num::NonZeroU64::new(v).map($private).ok_or_else(|| E::custom(format!("invalid value {} for {} when visiting u64", v, stringify!($private))))
                    }
                    fn visit_i64<E: de::Error>(self, v: i64) -> Result<$private, E> {
                        let v = u64::try_from(v).or_else(|_| negative(&v))?;
                        std::num::NonZeroU64::new(v).map_or_else(|| zero(&v), |v| Ok($private(v)))
                    }
                    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<$private, A::Error> {
                        let v = a.next_element::<std::num::NonZeroU64>()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
                        let _ = a.next_element::<de::IgnoredAny>()?;
                        Ok($private(v))
                    }
                }
                d.deserialize_any(V)
            }
        }
        }
        use $m::$private;
        #[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $public($private);
    };
}
impl Default for Px { fn default() -> Self { Self::from_one() } }
    const SUFFIX: &str = "";
    nonzero_qty!(px, PxPriv, Px);
    use std::{io, ptr::drop_in_place, hint::black_box};
    impl Px {
        #[inline(never)]
        pub unsafe fn one<T>(p: *mut io::Error) {
            black_box(size_of::<T>());
            drop_in_place(p);
        }
        #[inline(never)]
        pub unsafe fn two<T>(p: *mut [io::Error; 2]) {
            black_box(size_of::<T>());
            drop_in_place(p);
        }
    }
}
#[no_mangle]
pub fn keep_px_io() {
    std::hint::black_box([qty::px::negative::<serde_json::Error> as *const (), qty::px::zero::<serde_json::Error> as *const ()]);
    std::hint::black_box([qty::Px::one::<u8> as *const (), qty::Px::two::<u8> as *const ()]);
}
