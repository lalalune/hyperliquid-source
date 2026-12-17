// SPDX-License-Identifier: MIT
// Independently authored from #115's observed tag/payload conversion.
#![allow(dead_code)]
#[derive(Debug)]
pub enum Content {
    Bool(bool), U8(u8), U16(u16), U32(u32), U64(u64),
    I8(i8), I16(i16), I32(i32), I64(i64), F32(f32), F64(f64),
    Char(char), String(String), Str(&'static str), ByteBuf(Vec<u8>), Bytes(&'static [u8]),
    None, Some(Box<Content>), Unit, Newtype(Box<Content>), Seq(Vec<Content>), Map(Vec<(Content, Content)>),
}
#[derive(Debug, PartialEq)]
pub enum Unexpected<'a> {
    Bool(bool), Unsigned(u64), Signed(i64), Float(f64), Char(char), Str(&'a str), Bytes(&'a [u8]),
    Unit, Option, Newtype, Seq, Map,
}
#[inline(never)]
fn dispatch(value: &Content) -> Unexpected<'_> {
    match value {
        Content::Bool(v) => Unexpected::Bool(*v),
        Content::U8(v) => Unexpected::Unsigned((*v).into()),
        Content::U16(v) => Unexpected::Unsigned((*v).into()),
        Content::U32(v) => Unexpected::Unsigned((*v).into()),
        Content::U64(v) => Unexpected::Unsigned(*v),
        Content::I8(v) => Unexpected::Signed((*v).into()),
        Content::I16(v) => Unexpected::Signed((*v).into()),
        Content::I32(v) => Unexpected::Signed((*v).into()),
        Content::I64(v) => Unexpected::Signed(*v),
        Content::F32(v) => Unexpected::Float((*v).into()),
        Content::F64(v) => Unexpected::Float(*v),
        Content::Char(v) => Unexpected::Char(*v),
        Content::String(v) => Unexpected::Str(v),
        Content::Str(v) => Unexpected::Str(v),
        Content::ByteBuf(v) => Unexpected::Bytes(v),
        Content::Bytes(v) => Unexpected::Bytes(v),
        Content::None | Content::Some(_) => Unexpected::Option,
        Content::Unit => Unexpected::Unit,
        Content::Newtype(_) => Unexpected::Newtype,
        Content::Seq(_) => Unexpected::Seq,
        Content::Map(_) => Unexpected::Map,
    }
}

#[no_mangle]
pub fn invoke<'a>(out: &mut core::mem::MaybeUninit<Unexpected<'a>>, value: &'a Content) { out.write(dispatch(value)); }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_tags_and_layouts() {
        assert_eq!(core::mem::size_of::<Content>(), 32);
        assert_eq!(core::mem::size_of::<Unexpected>(), 24);
        let cases = [
            (Content::Bool(true), Unexpected::Bool(true)),
            (Content::U8(255), Unexpected::Unsigned(255)),
            (Content::U16(65535), Unexpected::Unsigned(65535)),
            (Content::U32(u32::MAX), Unexpected::Unsigned(u32::MAX as u64)),
            (Content::U64(u64::MAX), Unexpected::Unsigned(u64::MAX)),
            (Content::I8(i8::MIN), Unexpected::Signed(-128)),
            (Content::I16(i16::MIN), Unexpected::Signed(-32768)),
            (Content::I32(i32::MIN), Unexpected::Signed(i32::MIN as i64)),
            (Content::I64(i64::MIN), Unexpected::Signed(i64::MIN)),
            (Content::F32(1.25), Unexpected::Float(1.25)),
            (Content::F64(-2.5), Unexpected::Float(-2.5)),
            (Content::Char('\u{10ffff}'), Unexpected::Char('\u{10ffff}')),
            (Content::String("owned".into()), Unexpected::Str("owned")),
            (Content::Str("borrowed"), Unexpected::Str("borrowed")),
            (Content::ByteBuf(vec![0,255]), Unexpected::Bytes(&[0,255])),
            (Content::Bytes(&[1,2]), Unexpected::Bytes(&[1,2])),
            (Content::None, Unexpected::Option),
            (Content::Some(Box::new(Content::Unit)), Unexpected::Option),
            (Content::Unit, Unexpected::Unit),
            (Content::Newtype(Box::new(Content::Unit)), Unexpected::Newtype),
            (Content::Seq(vec![]), Unexpected::Seq),
            (Content::Map(vec![]), Unexpected::Map),
        ];
        for (tag, (input, expected)) in cases.iter().enumerate() {
            assert_eq!(unsafe { *(input as *const Content as *const u8) }, tag as u8);
            assert_eq!(dispatch(input), *expected);
        }
    }
    #[test]
    fn numeric_and_empty_boundaries() {
        for v in [0, 1, u64::MAX] { assert_eq!(dispatch(&Content::U64(v)), Unexpected::Unsigned(v)); }
        for v in [i64::MIN, -1, 0, 1, i64::MAX] { assert_eq!(dispatch(&Content::I64(v)), Unexpected::Signed(v)); }
        for v in [-0.0f32, 0.0, f32::MIN_POSITIVE, f32::MAX, f32::INFINITY, f32::NEG_INFINITY] {
            if let Unexpected::Float(x) = dispatch(&Content::F32(v)) { assert_eq!(x.to_bits(), (v as f64).to_bits()); } else { panic!() }
        }
        assert!(matches!(dispatch(&Content::F32(f32::NAN)), Unexpected::Float(x) if x.is_nan()));
        assert_eq!(dispatch(&Content::String(String::new())), Unexpected::Str(""));
        assert_eq!(dispatch(&Content::ByteBuf(vec![])), Unexpected::Bytes(&[]));
    }
}
