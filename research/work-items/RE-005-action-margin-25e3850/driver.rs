use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    arms::retain();
    black_box(std::io::Write::write_all as fn(&mut Vec<u8>, &[u8]) -> std::io::Result<()>);
    black_box(arms::margin as fn(&arms::UpdateIsolatedMarginAction, &mut _) -> _);
    black_box(arms::update as fn(&arms::UpdateUserLeverageAction, &mut _) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
mod arms {
    use super::*;
    use std::num::NonZeroU32;
    pub struct Asset(pub u32);
    impl Serialize for Asset {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u32(self.0)
        }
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
        black_box(M::entry::<bool> as fn(_, _, _) -> _);

        black_box(Tagged::serialize_struct as fn(_, _, _) -> _);
    }

    pub struct UpdateUserLeverageAction {
        pub asset: Asset,
        pub is_cross: bool,
        pub leverage: NonZeroU32,
    }
    pub fn update(a: &UpdateUserLeverageAction, w: &mut Compact) -> serde_json::Result<()> {
        a.serialize(Tagged {
            ty: "Action",
            variant: "UpdateUserLeverage",
            key: "type",
            value: "updateLeverage",
            delegate: w,
        })
    }
    impl UpdateUserLeverageAction {
        #[inline(never)]
        fn serialize(&self, s: Tagged) -> serde_json::Result<()> {
            use serde::ser::SerializeStruct;
            let mut m = s.serialize_struct("UpdateUserLeverageAction", 3)?;
            m.outlined("asset", &self.asset)?;
            m.outlined("isCross", &self.is_cross)?;
            m.number("leverage", self.leverage.get())?;
            m.end()
        }
    }

    pub struct UpdateIsolatedMarginAction {
        pub asset: Asset,
        pub is_buy: bool,
        pub ntli: i64,
    }
    pub fn margin(a: &UpdateIsolatedMarginAction, w: &mut Compact) -> serde_json::Result<()> {
        a.serialize(Tagged {
            ty: "Action",
            variant: "UpdateIsolatedMargin",
            key: "type",
            value: "updateIsolatedMargin",
            delegate: w,
        })
    }
    impl UpdateIsolatedMarginAction {
        #[inline(never)]
        fn serialize(&self, s: Tagged) -> serde_json::Result<()> {
            use serde::ser::SerializeStruct;
            let mut m = s.serialize_struct("UpdateIsolatedMarginAction", 3)?;
            m.outlined("asset", &self.asset)?;
            m.outlined("isBuy", &self.is_buy)?;
            m.number("ntli", self.ntli)?;
            m.end()
        }
    }
}
