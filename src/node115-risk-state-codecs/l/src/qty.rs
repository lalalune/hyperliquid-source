// Fixed-point quantities: each wraps a private integer with its own visitor.
use super::*;
use serde::de;
use serde::de::Deserializer;
use serde::de::SeqAccess;
use serde::de::Visitor;
use serde::Deserialize;
use std::fmt;
use std::num::NonZeroU64;

const SUFFIX: &str = "";

// A bare signed integer in a snapshot is the native encoding for the
// signed quantities (Ntli/Szi), so visit_i64 must admit negative values
// for them while still rejecting negatives for the unsigned quantities
// and Px. Routing every type through u64 first dropped every negative
// signed quantity on restore, even though the seq form accepted it.
trait FromVisitedI64: Sized {
    fn from_visited_i64(value: i64) -> Option<Self>;
}
impl FromVisitedI64 for i64 {
    fn from_visited_i64(value: i64) -> Option<Self> {
        Some(value)
    }
}
impl FromVisitedI64 for u64 {
    fn from_visited_i64(value: i64) -> Option<Self> {
        u64::try_from(value).ok()
    }
}
impl FromVisitedI64 for NonZeroU64 {
    fn from_visited_i64(value: i64) -> Option<Self> {
        u64::try_from(value).ok().and_then(NonZeroU64::new)
    }
}

macro_rules! qty {
    ($private:ident, $public:ident, $int:ty, $name:literal) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
        pub struct $private(pub $int);
        impl<'de> Deserialize<'de> for $private {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $private;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str(&format!("{}{} for {}", $name, SUFFIX, stringify!($private)))
                    }
                    fn visit_u64<E: de::Error>(self, v: u64) -> Result<$private, E> {
                        <$int>::try_from(v).map($private).map_err(|_| {
                            E::custom(format!("invalid value {} for {} when visiting u64", v, stringify!($private)))
                        })
                    }
                    fn visit_i64<E: de::Error>(self, v: i64) -> Result<$private, E> {
                        <$int>::from_visited_i64(v).map($private).ok_or_else(|| {
                            E::custom(format!("invalid value {} for {} when visiting i64", v, stringify!($private)))
                        })
                    }
                    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<$private, A::Error> {
                        let v = a.next_element::<$int>()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
                        Ok($private(v))
                    }
                }
                d.deserialize_any(V)
            }
        }
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
        pub struct $public(pub $private);
    };
}
qty!(NtliPriv, Ntli, i64, "i64");
qty!(SziPriv, Szi, i64, "i64");
qty!(SzPriv, Sz, u64, "u64");
qty!(NtlPriv, Ntl, u64, "u64");
qty!(BigNtlPriv, BigNtl, u64, "u64");
qty!(WeiPriv, Wei, u64, "u64");
qty!(PxPriv, Px, NonZeroU64, "NonZeroU64");
pub fn exercise(b: &[u8]) {
    de::<(Ntli, Szi)>(b);
    de::<(Sz, Ntl)>(b);
    de::<(BigNtl, Wei)>(b);
    de::<Px>(b);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_quantities_restore_negative_bare_integers() {
        assert_eq!(
            serde_json::from_str::<NtliPriv>("-5").unwrap(),
            NtliPriv(-5)
        );
        assert_eq!(serde_json::from_str::<SziPriv>("-5").unwrap(), SziPriv(-5));
        // The seq form already accepted negatives; both forms must agree.
        assert_eq!(
            serde_json::from_str::<NtliPriv>("[-5]").unwrap(),
            NtliPriv(-5)
        );
    }

    #[test]
    fn unsigned_quantities_still_reject_negative_bare_integers() {
        assert!(serde_json::from_str::<NtlPriv>("-5").is_err());
        assert!(serde_json::from_str::<SzPriv>("-5").is_err());
        assert!(serde_json::from_str::<PxPriv>("-5").is_err());
        assert!(serde_json::from_str::<PxPriv>("0").is_err());
    }

    #[test]
    fn signed_quantities_still_reject_above_i64_max() {
        assert!(serde_json::from_str::<NtliPriv>("18446744073709551615").is_err());
        assert!(serde_json::from_str::<SziPriv>("18446744073709551615").is_err());
    }
}
