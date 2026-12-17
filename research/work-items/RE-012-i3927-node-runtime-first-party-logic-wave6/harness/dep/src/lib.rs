#![forbid(unsafe_code)]
use std::any::Any;
use std::hint::black_box;
use std::sync::Arc;

// 1. BoxDynEnumWrap (0x5a51cf0, 138 B): defined in dep so Box<dyn DynA>::drop inlines pre-LTO
pub trait DynA: Send {}
impl DynA for u64 {}

#[repr(C)]
pub struct BoxDynEnumWrap {
    pub pad: u64,
    pub inner: BoxDynInner,
}

#[repr(u8)]
pub enum BoxDynInner {
    A(u64),
    B(u64),
    C(Box<dyn DynA>),
}

#[inline(never)]
pub fn keep_box_dyn_enum(x: BoxDynEnumWrap) -> Box<dyn Any> {
    Box::new(x)
}

// 2. ArcPayloadC for Box376OrArc (0x5a4e770 / 0x2c9b1b0, 2x132 B): cross-crate Arc::drop_slow via GOT
pub struct ArcPayloadC(pub [u64; 6]);

#[inline(never)]
pub fn touch_arc_c(x: Arc<ArcPayloadC>) {
    black_box(x);
}

// 3. Duration RMP deserialize entry (0x5656770, 326 B): cross-crate decode_f64_with_marker via GOT
#[repr(u8)]
pub enum RmpErr {
    V0(&'static u64),
    V1([u64; 3]),
    V2([u64; 3]),
    V3([u64; 3]),
    V4([u64; 3]),
    V5([u64; 3]),
    V6([u64; 3]),
    V7([u64; 3]),
    V8([u64; 3]),
}

#[repr(C)]
pub struct RmpReader<'a> {
    pub pad: [u64; 2],
    pub slice: &'a [u8],
    pub peeked: Option<Marker>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Marker {
    FixPos(u8) = 0x00,
    FixMap(u8) = 0x80,
    FixArray(u8) = 0x90,
    FixStr(u8) = 0xa0,
    Null = 0xc0,
    Reserved = 0xc1,
    False = 0xc2,
    True = 0xc3,
    Bin8 = 0xc4,
    Bin16 = 0xc5,
    Bin32 = 0xc6,
    Ext8 = 0xc7,
    Ext16 = 0xc8,
    Ext32 = 0xc9,
    F32 = 0xca,
    F64 = 0xcb,
    U8 = 0xcc,
    U16 = 0xcd,
    U32 = 0xce,
    U64 = 0xcf,
    I8 = 0xd0,
    I16 = 0xd1,
    I32 = 0xd2,
    I64 = 0xd3,
    FixExt1 = 0xd4,
    FixExt2 = 0xd5,
    FixExt4 = 0xd6,
    FixExt8 = 0xd7,
    FixExt16 = 0xd8,
    Str8 = 0xd9,
    Str16 = 0xda,
    Str32 = 0xdb,
    Array16 = 0xdc,
    Array32 = 0xdd,
    Map16 = 0xde,
    Map32 = 0xdf,
    FixNeg(i8) = 0xe0,
}

impl Marker {
    #[inline]
    pub fn from_u8(n: u8) -> Marker {
        match n {
            0x00..=0x7f => Marker::FixPos(n),
            0xe0..=0xff => Marker::FixNeg(n as i8),
            0x80..=0x8f => Marker::FixMap(n & 0x0f),
            0x90..=0x9f => Marker::FixArray(n & 0x0f),
            0xa0..=0xbf => Marker::FixStr(n & 0x1f),
            0xc0 => Marker::Null,
            0xc1 => Marker::Reserved,
            0xc2 => Marker::False,
            0xc3 => Marker::True,
            0xc4 => Marker::Bin8,
            0xc5 => Marker::Bin16,
            0xc6 => Marker::Bin32,
            0xc7 => Marker::Ext8,
            0xc8 => Marker::Ext16,
            0xc9 => Marker::Ext32,
            0xca => Marker::F32,
            0xcb => Marker::F64,
            0xcc => Marker::U8,
            0xcd => Marker::U16,
            0xce => Marker::U32,
            0xcf => Marker::U64,
            0xd0 => Marker::I8,
            0xd1 => Marker::I16,
            0xd2 => Marker::I32,
            0xd3 => Marker::I64,
            0xd4 => Marker::FixExt1,
            0xd5 => Marker::FixExt2,
            0xd6 => Marker::FixExt4,
            0xd7 => Marker::FixExt8,
            0xd8 => Marker::FixExt16,
            0xd9 => Marker::Str8,
            0xda => Marker::Str16,
            0xdb => Marker::Str32,
            0xdc => Marker::Array16,
            0xdd => Marker::Array32,
            0xde => Marker::Map16,
            0xdf => Marker::Map32,
        }
    }
}

#[inline(never)]
pub fn decode_f64_with_marker(r: &mut RmpReader<'_>, m: Marker) -> Result<f64, RmpErr> {
    black_box((r, m));
    black_box(Ok(0.0))
}
