//! Readers of the private integer types behind the signed quantities and prices of node #115.
#![forbid(unsafe_code)]
use serde::{de::{self, SeqAccess, Visitor}, Deserialize, Deserializer};
use serde::Deserialize as De;
use std::fmt;

/// Quantities kept as `u64`.
macro_rules! unsigned_qty {
    ($m:ident, $private:ident, $public:ident) => {
        pub mod $m { use super::*;
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
        pub struct $private(u64);
        impl<'de> Deserialize<'de> for $private {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $private;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str(&format!("{}{} for {}", "u64", "", stringify!($private)))
                    }
                    fn visit_u64<E: de::Error>(self, v: u64) -> Result<$private, E> { Ok($private(v)) }
                    fn visit_i64<E: de::Error>(self, v: i64) -> Result<$private, E> {
                        let v = u64::try_from(v).or_else(|_| Err(E::custom(format!("invalid value {} for {} when visiting i64", v, stringify!($private)))))?;
                        Ok($private(v))
                    }
                    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<$private, A::Error> {
                        let v = a.next_element::<u64>()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
                        let _ = a.next_element::<de::IgnoredAny>()?;
                        Ok($private(v))
                    }
                }
                d.deserialize_any(V)
            }
        }
        }
        use $m::$private;
        #[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
        pub struct $public($private);
    };
}
/// The signed counterpart.
macro_rules! signed_qty {
    ($m:ident, $private:ident, $public:ident) => {
        pub mod $m { use super::*;
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
        pub struct $private(i64);
        impl<'de> Deserialize<'de> for $private {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $private;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str(&format!("{}{} for {}", "i64", "", stringify!($private)))
                    }
                    fn visit_i64<E: de::Error>(self, v: i64) -> Result<$private, E> { Ok($private(v)) }
                    fn visit_u64<E: de::Error>(self, v: u64) -> Result<$private, E> {
                        let v = i64::try_from(v).or_else(|_| Err(E::custom(format!("invalid value {} for {} when visiting u64", v, stringify!($private)))))?;
                        Ok($private(v))
                    }
                    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<$private, A::Error> {
                        let v = a.next_element::<i64>()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
                        let _ = a.next_element::<de::IgnoredAny>()?;
                        Ok($private(v))
                    }
                }
                d.deserialize_any(V)
            }
        }
        }
        use $m::$private;
        #[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
        pub struct $public($private);
    };
}
/// The same reader for quantities that are never zero.
macro_rules! nonzero_qty {
    ($m:ident, $private:ident, $public:ident) => {
        pub mod $m { use super::*;
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $private(std::num::NonZeroU64);
        impl<'de> Deserialize<'de> for $private {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $private;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str(&format!("{}{} for {}", "NonZeroU64", "", stringify!($private)))
                    }
                    fn visit_u64<E: de::Error>(self, v: u64) -> Result<$private, E> {
                        let v = std::num::NonZeroU64::new(v).map_or_else(|| Err(E::custom(format!("invalid value {} for {} when visiting u64", v, stringify!($private)))), Ok)?;
                        Ok($private(v))
                    }
                    fn visit_i64<E: de::Error>(self, v: i64) -> Result<$private, E> {
                        let v = u64::try_from(v).or_else(|_| Err(E::custom(format!("invalid value {} for {} converting to intermediate u64 when visiting i64", v, stringify!($private)))))?;
                        let v = std::num::NonZeroU64::new(v).map_or_else(|| Err(E::custom(format!("invalid value {} for {} when visiting i64", v, stringify!($private)))), Ok)?;
                        Ok($private(v))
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

/// #115 holds up to three readers of one name per group; the modules only keep them apart.
pub mod first { use super::*; unsigned_qty!(wei, WeiPriv, Wei); unsigned_qty!(sz, SzPriv, Sz); unsigned_qty!(ntl, NtlPriv, Ntl); unsigned_qty!(big, BigNtlPriv, BigNtl); signed_qty!(ntli, NtliPriv, Ntli); signed_qty!(szi, SziPriv, Szi); nonzero_qty!(px, PxPriv, Px); }
pub mod second { use super::*; signed_qty!(ntli, NtliPriv, Ntli); signed_qty!(szi, SziPriv, Szi); nonzero_qty!(px, PxPriv, Px); }
pub mod third { use super::*; signed_qty!(ntli, NtliPriv, Ntli); signed_qty!(szi, SziPriv, Szi); nonzero_qty!(px, PxPriv, Px); }

#[inline(never)]
pub fn other_errors(n: usize, a: u64) -> [serde_json::Error; 4] {
    use serde::de::Error as _;
    [
        serde_json::Error::invalid_length(n, &Wide(a)),
        serde_json::Error::invalid_length(n + 1, &Narrow(a as u8)),
        serde_json::Error::invalid_type(de::Unexpected::Unsigned(a), &Wide(a)),
        serde_json::Error::invalid_type(de::Unexpected::Unsigned(n as u64), &Narrow(a as u8)),
    ]
}
/// Other records of the node report lengths and types too; two further `Expected` types stand in for them.
struct Wide(u64);
struct Narrow(u8);
impl de::Expected for Wide { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.0) } }
impl de::Expected for Narrow { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "q{}", self.0) } }

#[inline(never)]
fn use_it<'a, T: Deserialize<'a>>(b: &'a [u8]) {
    let _ = std::hint::black_box(rmp_serde::from_slice::<T>(b));
    let _ = std::hint::black_box(serde_json::from_slice::<T>(b));
    if let Ok(s) = std::str::from_utf8(b) { let _ = std::hint::black_box(serde_json::from_str::<T>(s)); }
}
macro_rules! all { ($b:ident; $($t:ty),*) => { $( use_it::<$t>($b); use_it::<Vec<$t>>($b); use_it::<($t, $t)>($b); use_it::<Option<$t>>($b); )* } }
/// A struct and an enum reader, so that the shared error constructors see more than one message.
#[derive(De)] #[serde(deny_unknown_fields)] pub struct Row { pub px: first::Px, pub sz: first::Szi, pub ntl: first::Ntli, pub time: i64, pub seq: u64, pub lag: Option<i64> }
#[derive(De)] pub enum Kind { Plain, Pair(first::Px, second::Px), Named { px: third::Px, szi: third::Szi } }
/// A share amount kept in wei (name from the 5-byte newtype name passed by #115 at 0x269b120).
#[derive(De)] pub struct Share(pub first::Wei);
pub fn exercise_all(b: &[u8]) {
    use_it::<Share>(b);
    use_it::<Row>(b); use_it::<i64>(b); use_it::<u64>(b); use_it::<std::num::NonZeroU64>(b); use_it::<(i64, u64)>(b); use_it::<Kind>(b); use_it::<Vec<Row>>(b); use_it::<Vec<Kind>>(b);
    std::hint::black_box(other_errors(b.len(), b[0] as u64));
    all!(b; first::Wei, first::Sz, first::Ntl, first::BigNtl, first::Ntli, first::Szi, first::Px, second::Ntli, second::Szi, second::Px, third::Ntli, third::Szi, third::Px);
}
