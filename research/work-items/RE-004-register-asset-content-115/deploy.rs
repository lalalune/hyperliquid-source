//! Deploy payloads, written through an internally tagged enum.
use crate::unvalidated::*;
use serde::{Serialize, Serializer};
use std::hint::black_box;

#[derive(Serialize)]
pub struct MarginTableId(pub u32);

#[derive(Serialize)]
pub struct DecimalString(pub String);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum MarginMode {
    Normal,
    NoCross,
    StrictIsolated,
}

pub struct RegisterAssetRequest2 {
    pub coin: UnvalidatedString,
    pub sz_decimals: u8,
    pub oracle_px: Unvalidated<DecimalString>,
    pub margin_table_id: Unvalidated<MarginTableId>,
    pub margin_mode: MarginMode,
}

/// Keep the request and three field calling conventions observable.
pub struct Anchor;

impl Serialize for Anchor {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        black_box(<RegisterAssetRequest2 as Serialize>::serialize::<S> as fn(&_, S) -> _);
        black_box(
            field::<S::SerializeStruct, UnvalidatedString> as fn(&mut _, &'static str, &_) -> _,
        );
        black_box(
            field::<S::SerializeStruct, Unvalidated<DecimalString>>
                as fn(&mut _, &'static str, &_) -> _,
        );
        black_box(
            field::<S::SerializeStruct, Unvalidated<MarginTableId>>
                as fn(&mut _, &'static str, &_) -> _,
        );
        serializer.serialize_unit()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum PerpDeploy {
    RegisterAsset2 {
        asset_request: RegisterAssetRequest2,
        dex: UnvalidatedString,
    },
    Anchored {
        anchor: Anchor,
    },
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Action {
    PerpDeploy(PerpDeploy),
}

#[inline(never)]
fn field<S: serde::ser::SerializeStruct, T: Serialize>(
    s: &mut S,
    name: &'static str,
    x: &T,
) -> Result<(), S::Error> {
    s.serialize_field(name, x)
}
impl Serialize for RegisterAssetRequest2 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("RegisterAssetRequest2", 5)?;
        field(&mut st, "coin", &self.coin)?;
        st.serialize_field("szDecimals", &self.sz_decimals)?;
        field(&mut st, "oraclePx", &self.oracle_px)?;
        field(&mut st, "marginTableId", &self.margin_table_id)?;
        st.serialize_field("marginMode", &self.margin_mode)?;
        st.end()
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn row(mode: MarginMode) -> RegisterAssetRequest2 {
        RegisterAssetRequest2 {
            coin: UnvalidatedString(UnvalidatedCollection("X".into())),
            sz_decimals: u8::MAX,
            oracle_px: Unvalidated(DecimalString("0".into())),
            margin_table_id: Unvalidated(MarginTableId(u32::MAX)),
            margin_mode: mode,
        }
    }

    #[test]
    fn offsets() {
        use std::mem::offset_of;
        assert_eq!(size_of::<RegisterAssetRequest2>(), 56);
        assert_eq!(offset_of!(RegisterAssetRequest2, coin), 0);
        assert_eq!(offset_of!(RegisterAssetRequest2, oracle_px), 24);
        assert_eq!(offset_of!(RegisterAssetRequest2, margin_table_id), 48);
        assert_eq!(offset_of!(RegisterAssetRequest2, margin_mode), 52);
        assert_eq!(offset_of!(RegisterAssetRequest2, sz_decimals), 53);
    }

    #[test]
    fn modes_and_maxima() {
        for (mode, name) in [
            (MarginMode::Normal, "normal"),
            (MarginMode::NoCross, "noCross"),
            (MarginMode::StrictIsolated, "strictIsolated"),
        ] {
            let req = row(mode);
            let mut expected=b"\x85\xa4coin\xa1X\xaaszDecimals\xcc\xff\xa8oraclePx\xa10\xadmarginTableId\xce\xff\xff\xff\xff\xaamarginMode".to_vec();
            expected.push(0xa0 + name.len() as u8);
            expected.extend_from_slice(name.as_bytes());
            assert_eq!(rmp_serde::to_vec_named(&req).unwrap(), expected);
            let action = Action::PerpDeploy(PerpDeploy::RegisterAsset2 {
                asset_request: req,
                dex: UnvalidatedString(UnvalidatedCollection(String::new())),
            });
            let bytes = rmp_serde::to_vec_named(&action).unwrap();
            assert!(bytes.windows(expected.len()).any(|v| v == expected));
        }
    }
}
