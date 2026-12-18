#[inline(never)]
fn encode<S: serde::Serializer>(output: &mut [u8], bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    if bytes.len() > output.len().saturating_sub(2) / 2 {
        return Err(serde::ser::Error::custom("short buffer"));
    }
    node115_alt_trading_action_serialize::hex::serialize_raw(output, bytes, s)
}
pub struct Fixed<const N: usize, const M: usize>(pub [u8; N]);
pub type Address = Fixed<20, 42>;
impl<const N: usize, const M: usize> Serialize for Fixed<N, M> {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = [0; M];
        encode(&mut text, &self.0, s)
    }
}
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    arms::retain();
    black_box(std::io::Write::write_all as fn(&mut Vec<u8>, &[u8]) -> std::io::Result<()>);
    black_box(arms::write as fn(&LiquidateAction, &mut _) -> _);
    black_box(serde_json::ser::write_part::<Vec<u8>> as fn(_, _) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
    black_box(encode::<&mut serde_json::Serializer<&mut Vec<u8>>> as fn(_, _, _) -> _);
}

use arms::LiquidateAction;

mod arms {
    use super::*;
    use node115_alt_trading_action_serialize::types::L1Map;
    use std::collections::BTreeSet;
    pub struct Asset(pub u32);
    impl Serialize for Asset {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u32(self.0)
        }
    }
    pub struct Map(L1Map<Address, BTreeSet<u32>>);
    impl Serialize for Map {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            self.0.serialize(s)
        }
    }
    #[allow(dead_code)]
    pub enum Request {
        Cross { liquidator_to_assets: Option<Map> },
        Isolated { asset: Asset },
    }
    impl Request {
        // Cross leaves both braces to the caller. Isolated uses the variant end method.
        #[inline(always)]
        fn write(&self, s: &mut Compact) -> serde_json::Result<bool> {
            use serde::ser::SerializeStructVariant;
            use serde::Serializer;
            match self {
                Self::Cross {
                    liquidator_to_assets,
                } => s
                    .optional_field("Cross", "liquidator_to_assets", liquidator_to_assets)
                    .map(|()| true),
                Self::Isolated { asset } => {
                    let mut m = s.serialize_struct_variant("LiquidateRequest", 1, "Isolated", 1)?;
                    m.serialize_field("asset", asset)?;
                    m.end().map(|()| false)
                }
            }
        }
    }
    pub struct LiquidateAction {
        pub user: Address,
        pub default_liquidator: Address,
        pub request: Request,
    }

    type Compact<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::CompactFormatter>;
    #[allow(dead_code)]
    struct Tagged<'a, 'b> {
        ty: &'static str,
        variant: &'static str,
        key: &'static str,
        value: &'static str,
        delegate: &'a mut Compact<'b>,
    }
    impl<'a, 'b> Tagged<'a, 'b> {
        #[inline(never)]
        fn serialize_struct(
            self,
            name: &'static str,
            len: usize,
        ) -> serde_json::Result<
            serde_json::ser::Compound<'a, &'b mut Vec<u8>, serde_json::ser::CompactFormatter>,
        > {
            use serde::{ser::SerializeStruct, Serializer};
            let mut m = self.delegate.serialize_struct(name, len + 1)?;
            m.serialize_field(self.key, self.value)?;
            Ok(m)
        }
    }
    pub fn retain() {
        type M<'a, 'b> =
            serde_json::ser::Compound<'a, &'b mut Vec<u8>, serde_json::ser::CompactFormatter>;

        black_box(M::entry::<Asset> as fn(_, _, _) -> _);
        black_box(M::entry::<Address> as fn(_, _, _) -> _);

        black_box(Tagged::serialize_struct as fn(_, _, _) -> _);
    }
    pub fn write(a: &LiquidateAction, w: &mut Compact) -> serde_json::Result<()> {
        a.serialize(Tagged {
            ty: "Action",
            variant: "Liquidate",
            key: "type",
            value: "liquidate",
            delegate: w,
        })
    }
    impl LiquidateAction {
        #[inline(never)]
        fn serialize(&self, s: Tagged) -> serde_json::Result<()> {
            use serde::ser::SerializeStruct;
            let mut m = s.serialize_struct("LiquidateAction", 3)?;
            m.outlined("user", &self.user)?;
            m.outlined("defaultLiquidator", &self.default_liquidator)?;
            m.field_with("request", |w| self.request.write(w))?;
            m.end()
        }
    }
}
