//! Clean-room `#![forbid(unsafe_code)]` reconstruction of node #115 FDE
//! `0x579c740..0x579c8f3` (`435 B`, FDE index `109090`,
//! FDE VA `0xf8ea5c`, `CIE 0xca6ed8`, `LSDA = None`, part of #3929
//! `foundation`, cross-referenced with #3923, #3924, #3912, #3906).
//!
//! Models the serde `VariantDeserializer::newtype_variant_seed` monomorphization
//! for a `#[serde(try_from = "TriggerRaw")]` trigger-order payload (`is_market`,
//! `trigger_px`, `tpsl`), called directly from `0x569a75c` inside
//! registered `node115-deps-wave-operations-569a550`.
//!
//! All crate, type, field, variant, and function names are descriptive
//! placeholders grounded in observed layouts, wire constants, and call edges,
//! not recovered private identifiers.

#![forbid(unsafe_code)]
use core::fmt;
use ext::{parse_px, Expected, L1Error, Unexpected};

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

#[derive(Debug)]
pub enum RmpError {
    E0(String),
    E1([u64; 3]),
    E2(u8),
    E3,
    E4(u32),
    E5,
    E6,
    E7,
    E8,
}

impl RmpError {
    #[cold]
    #[inline(never)]
    fn custom<T: fmt::Display>(msg: T) -> Self {
        core::hint::black_box(RmpError::E0(msg.to_string()))
    }

    #[inline(always)]
    fn invalid_type(unexp: Unexpected<'_>, exp: &dyn Expected) -> Self {
        Self::custom(format_args!("invalid type: {}, expected {}", unexp, exp))
    }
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

#[inline(never)]
fn deserialize_trigger_raw(c: Content) -> Result<TriggerRaw, RmpError> {
    let c = core::hint::black_box(c);
    match c {
        Content::String(s) => Ok(TriggerRaw {
            is_market: true,
            trigger_px: s,
            tpsl: Tpsl::Sl,
        }),
        _ => Err(RmpError::E3),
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

#[inline]
fn deserialize_trigger_order(c: Content) -> Result<TriggerOrder, RmpError> {
    let r = deserialize_trigger_raw(c);
    match r {
        Ok(raw) => {
            let TriggerRaw { is_market, tpsl, trigger_px } = raw;
            let px = (trigger_px,);
            try_from_fields(is_market, tpsl, px.0).map_err(RmpError::custom)
        }
        Err(e) => Err(e),
    }
}

#[inline(never)]
pub fn target_newtype_variant(v: Option<Content>) -> Result<TriggerOrder, RmpError> {
    match v {
        Some(c) => deserialize_trigger_order(c),
        None => Err(RmpError::invalid_type(Unexpected::UnitVariant, &"newtype variant")),
    }
}

pub fn keep_custom_args_polymorphic(x: u32) -> RmpError {
    RmpError::custom(format_args!("other {}", x))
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
        assert_eq!(size_of::<RmpError>(), 32);
        assert_eq!(size_of::<Result<TriggerOrder, RmpError>>(), 32);
        assert_eq!(size_of::<Result<TriggerRaw, RmpError>>(), 40);
    }

    #[test]
    fn none_reports_invalid_type_newtype_variant() {
        match target_newtype_variant(None) {
            Err(RmpError::E0(msg)) => assert_eq!(msg, "invalid type: unit variant, expected newtype variant"),
            other => panic!("unexpected result: {other:?}"),
        }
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
        match target_newtype_variant(Some(Content::String("not-a-px".into()))) {
            Err(RmpError::E0(msg)) => assert_eq!(msg, "l1err"),
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[test]
    fn some_raw_err_propagates() {
        assert!(matches!(target_newtype_variant(Some(Content::Unit)), Err(RmpError::E3)));
    }
}
