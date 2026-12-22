#![allow(dead_code)]
//! node #115 0x25df300 / 0x46a79a0 / 0x50bee80: <T as Deserialize>::deserialize::<U8Deserializer<rmp_serde::decode::Error>>
//! for a type deserialized through serde(from = "UsdcNtlScaleSerde"). The tuple struct layout (f64, u64) is the one
//! that RE-001-node115-vendored-p05-json-access uses for its matched JSON reader; the second field and the From
//! conversion are inferred from the Ok path of the target (only the f64 at +8 is kept), not recovered from source.

/// Types in their own module (their readers get their own codegen unit).
pub mod types {
    use serde::Deserialize;

    #[derive(Deserialize)]
    pub struct UsdcNtlScaleSerde(pub f64, pub u64);

    #[derive(Deserialize)]
    #[serde(from = "UsdcNtlScaleSerde")]
    pub struct UsdcNtlScale(pub f64);

    #[derive(Deserialize, Clone, Copy)]
    pub struct Tok(pub u64);

    #[derive(Deserialize)]
    pub struct UsdcB(pub Tok);

    impl From<UsdcNtlScaleSerde> for UsdcNtlScale {
        fn from(s: UsdcNtlScaleSerde) -> Self {
            UsdcNtlScale(s.0)
        }
    }
}

use types::*;

type E = rmp_serde::decode::Error;
type U8De = serde::de::value::U8Deserializer<E>;

#[derive(serde::Deserialize)]
pub struct S2<A, B> {
    a: A,
    b: B,
}

pub fn all() {
    use serde::Deserialize;
    let raw = std::hint::black_box(&[1u8, 2, 3][..]);
    std::hint::black_box(rmp_serde::from_slice::<S2<UsdcNtlScale, u64>>(raw).is_ok());
    // In the target the reader is reached by a direct call from a sequence access in another unit (the
    // Clearinghouse bin sequence visitor). Here two build devices stand in for that context: the rmp struct
    // reader below keeps the visitor visit_u64 inlined into it, and taking its address keeps the sret
    // return (mov rax, rbx). Neither is a claim about the node source.
    std::hint::black_box(<UsdcNtlScale as Deserialize<'static>>::deserialize::<U8De> as fn(U8De) -> Result<UsdcNtlScale, E>);
}
