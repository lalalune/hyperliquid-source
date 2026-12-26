//! Clean-room `#![forbid(unsafe_code)]` reconstruction of node #115 FDE
//! `0x21cea90..0x21cebea` (`346 B`, FDE index `15318`,
//! FDE VA `0xcee9dc`, `CIE 0xca6ed8`, `LSDA = None`, part of #3929
//! `foundation`, cross-referenced with #3923, #3924, #3912, #3906).
//!
//! Models the JSON-side serde `VariantDeserializer::newtype_variant_seed`
//! monomorphization for a `#[serde(try_from = "TriggerRaw")]` trigger-order
//! payload (`is_market`, `trigger_px`, `tpsl`), called directly from
//! `0x1ff3296` inside registered `node115-deps-wave-operations-1ff30a0`.
//!
//! All crate, type, field, variant, and function names are descriptive
//! placeholders grounded in observed layouts, wire constants, and call edges,
//! not recovered private identifiers.

#![forbid(unsafe_code)]
use core::fmt;
use ext::{parse_px, JsonError, L1Error, Unexpected};

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Tpsl {
    Tp = 0,
    Sl = 1,
}

pub struct TriggerRaw {
    pub is_market: bool,
    pub trigger_px: String,
    pub tpsl: Tpsl,
}

#[derive(Debug, PartialEq, Eq)]
pub struct TriggerOrder {
    pub is_market: bool,
    pub trigger_px: u64,
    pub tpsl: Tpsl,
}

pub enum Content {
    Bool(bool),
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    I8(i8),
    I16(i16),
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
    Char(char),
    String(String),
    Str(&'static str),
    ByteBuf(Vec<u8>),
    Bytes(&'static [u8]),
    None,
    Some(Box<Content>),
    Unit,
    Newtype(Box<Content>),
    Seq(Vec<Content>),
    Map(Vec<(Content, Content)>),
}

#[cold]
#[inline(never)]
fn json_custom<T: fmt::Display>(msg: T) -> JsonError {
    core::hint::black_box(JsonError(Box::new(msg.to_string())))
}

#[inline(never)]
fn deserialize_trigger_raw(c: Content) -> Result<TriggerRaw, JsonError> {
    let c = core::hint::black_box(c);
    match c {
        Content::String(s) => Ok(TriggerRaw {
            is_market: true,
            trigger_px: s,
            tpsl: Tpsl::Sl,
        }),
        _ => Err(JsonError(Box::new("raw err".into()))),
    }
}

fn try_from_fields(is_market: bool, tpsl: Tpsl, trigger_px: String) -> Result<TriggerOrder, L1Error> {
    let trigger_px = parse_px(trigger_px)?;
    Ok(TriggerOrder {
        is_market,
        trigger_px,
        tpsl,
    })
}

#[inline(never)]
pub fn target_newtype_variant(v: Option<Content>) -> Result<TriggerOrder, JsonError> {
    match v {
        Some(c) => deserialize_trigger_raw(c).and_then(|raw| {
            try_from_fields(raw.is_market, raw.tpsl, raw.trigger_px).map_err(json_custom)
        }),
        None => Err(JsonError::invalid_type(Unexpected::UnitVariant, &"newtype variant")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    #[test]
    fn layout_invariants_match_node115() {
        assert_eq!(size_of::<L1Error>(), 112);
        assert_eq!(align_of::<L1Error>(), 16);
        assert_eq!(size_of::<Result<u64, L1Error>>(), 112);
        assert_eq!(size_of::<Result<TriggerOrder, L1Error>>(), 112);
        assert_eq!(size_of::<JsonError>(), 8);
        assert_eq!(size_of::<Result<TriggerOrder, JsonError>>(), 16);
        assert_eq!(size_of::<Result<TriggerRaw, JsonError>>(), 32);
    }

    #[test]
    fn none_reports_invalid_type_newtype_variant() {
        let err = target_newtype_variant(None).unwrap_err();
        assert_eq!(*err.0, "invalid type: unit variant, expected newtype variant");
    }

    #[test]
    fn some_ok_parses_trigger_order() {
        let order = target_newtype_variant(Some(Content::String("42500".into()))).unwrap();
        assert_eq!(
            order,
            TriggerOrder {
                is_market: true,
                trigger_px: 42500,
                tpsl: Tpsl::Sl,
            }
        );
    }

    #[test]
    fn some_bad_px_maps_l1_error() {
        let err = target_newtype_variant(Some(Content::String("not-a-px".into()))).unwrap_err();
        assert_eq!(*err.0, "l1err");
    }

    #[test]
    fn some_raw_err_propagates() {
        let err = target_newtype_variant(Some(Content::Unit)).unwrap_err();
        assert_eq!(*err.0, "raw err");
    }
}
