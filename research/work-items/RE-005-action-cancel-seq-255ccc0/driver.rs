use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    arms::retain();
    black_box(arms::write as fn(&arms::CancelAction, &mut _) -> _);
    black_box(arms::margin as fn(&arms::UpdateIsolatedMarginAction, &mut _) -> _);
    black_box(arms::update as fn(&arms::UpdateUserLeverageAction, &mut _) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
mod arms {
    use super::*;
    use std::num::NonZeroU32;
    pub struct Asset(pub u32);
    impl Serialize for Asset {
        #[inline(always)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u32(self.0)
        }
    }
    type Pretty<'a> =
        serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>;
    #[allow(dead_code)]
    struct Tagged<'a, 'b> {
        ty: &'static str,
        variant: &'static str,
        key: &'static str,
        value: &'static str,
        delegate: &'a mut Pretty<'b>,
    }
    impl<'a, 'b> Tagged<'a, 'b> {
        #[inline(never)]
        fn serialize_struct(
            self,
            name: &'static str,
            len: usize,
        ) -> serde_json::Result<
            serde_json::ser::Compound<
                'a,
                &'b mut Vec<u8>,
                serde_json::ser::PrettyFormatter<'static>,
            >,
        > {
            use serde::{ser::SerializeStruct, Serializer};
            let mut m = self.delegate.serialize_struct(name, len + 1)?;
            m.serialize_field(self.key, self.value)?;
            Ok(m)
        }
    }
    pub fn retain() {
        black_box(records::<&mut Pretty> as fn(_, _) -> _);

        black_box(Tagged::serialize_struct as fn(_, _, _) -> _);
    }
    #[cfg(not(cloid))]
    use node115_alt_trading_action_serialize::types::{Asset as AssetId, Oid};
    #[cfg(not(cloid))]
    pub struct Cancel {
        pub a: AssetId,
        pub o: Oid,
    }
    #[cfg(not(cloid))]
    impl Serialize for Cancel {
        #[inline(always)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStruct;
            let mut m = s.serialize_struct("Cancel", 2)?;
            m.serialize_field("a", &self.a)?;
            m.serialize_field("o", &self.o)?;
            m.end()
        }
    }
    #[cfg(cloid)]
    use node115_alt_trading_action_serialize::types::{Asset as AssetId, Cloid};
    #[cfg(cloid)]
    pub struct Cancel {
        pub asset: AssetId,
        pub cloid: Cloid,
    }
    #[cfg(cloid)]
    impl Serialize for Cancel {
        #[inline(always)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStruct;
            let mut m = s.serialize_struct("CancelByCloid", 2)?;
            m.serialize_field("asset", &self.asset)?;
            m.serialize_field("cloid", &self.cloid)?;
            m.end()
        }
    }
    #[inline(never)]
    fn records<S: serde::Serializer>(s: S, orders: &Vec<Cancel>) -> Result<S::Ok, S::Error> {
        orders.serialize(s)
    }
    struct Records<'a>(&'a Vec<Cancel>);
    impl Serialize for Records<'_> {
        #[inline(always)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            records(s, self.0)
        }
    }
    pub struct UpdateUserLeverageAction {
        pub asset: Asset,
        pub is_cross: u8,
        pub leverage: NonZeroU32,
    }
    pub fn update(a: &UpdateUserLeverageAction, w: &mut Pretty) -> serde_json::Result<()> {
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
            m.asset("asset", &self.asset.0)?;
            m.serialize_field("isCross", &(self.is_cross & 1 != 0))?;
            m.serialize_field("leverage", &{ self.leverage })?;
            m.finish()
        }
    }

    pub struct UpdateIsolatedMarginAction {
        pub asset: Asset,
        pub is_buy: u8,
        pub ntli: i64,
    }
    pub fn margin(a: &UpdateIsolatedMarginAction, w: &mut Pretty) -> serde_json::Result<()> {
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
            m.asset("asset", &self.asset.0)?;
            m.serialize_field("isBuy", &(self.is_buy & 1 != 0))?;
            m.serialize_field("ntli", &{ self.ntli })?;
            m.finish()
        }
    }
    pub struct Flag(u8);
    impl Serialize for Flag {
        #[inline(always)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_bool(self.0 != 0)
        }
    }
    pub struct CancelAction {
        pub cancels: Vec<Cancel>,
        pub f: Flag,
    }
    pub fn write(a: &CancelAction, w: &mut Pretty) -> serde_json::Result<()> {
        a.serialize(Tagged {
            ty: "Action",
            variant: if cfg!(cloid) {
                "CancelByCloid"
            } else {
                "Cancel"
            },
            key: "type",
            value: if cfg!(cloid) {
                "cancelByCloid"
            } else {
                "cancel"
            },
            delegate: w,
        })
    }
    impl CancelAction {
        #[inline(never)]
        fn serialize(&self, s: Tagged) -> serde_json::Result<()> {
            use serde::ser::SerializeStruct;
            let mut m = s.serialize_struct(
                if cfg!(cloid) {
                    "CancelByCloidAction"
                } else {
                    "CancelAction"
                },
                if self.f.0 != 0 { 2 } else { 1 },
            )?;
            m.serialize_field("cancels", &Records(&self.cancels))?;
            if self.f.0 != 0 {
                m.serialize_field("f", &self.f)?;
            }
            m.finish()
        }
    }
}
