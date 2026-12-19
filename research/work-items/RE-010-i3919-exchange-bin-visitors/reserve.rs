#[derive(Deserialize)]
struct Spot(u64);
struct Ntl(u64);
impl<'de> Deserialize<'de> for Ntl {
    #[inline(never)]
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Ntl;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("tuple struct Ntl")
            }
            fn visit_newtype_struct<X: serde::Deserializer<'de>>(self, inner: X) -> Result<Ntl, X::Error> {
                u64::deserialize(inner).map(Ntl)
            }
        }
        d.deserialize_newtype_struct("Ntl", Visitor)
    }
}

#[derive(Deserialize)]
struct DeterministicEma {
    num: f64,
    denom: f64,
    decay_duration: f64,
    last_sample_time: Option<(std::num::NonZeroI32, u32, u32)>,
    n_samples: usize,
}
#[derive(Deserialize)]
pub struct ReserveAccumulator {
    spot: Spot,
    order_ntl: Ntl,
    max_px: f64,
    ema: DeterministicEma,
}
