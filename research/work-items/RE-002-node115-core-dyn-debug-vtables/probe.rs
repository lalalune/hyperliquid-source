use core::fmt::{Debug, Display};
use core::hint::black_box;
#[inline(never)] pub fn d_u64() -> &'static dyn Debug { black_box(&0u64) }
#[inline(never)] pub fn d_i64() -> &'static dyn Debug { black_box(&0i64) }
#[inline(never)] pub fn d_unit() -> &'static dyn Debug { black_box(&()) }
#[inline(never)] pub fn d_char() -> &'static dyn Debug { black_box(&'a') }
#[inline(never)] pub fn d_u32() -> &'static dyn Debug { black_box(&0u32) }
#[inline(never)] pub fn d_u8() -> &'static dyn Debug { black_box(&0u8) }
#[inline(never)] pub fn d_err() -> &'static dyn Debug { black_box(&core::fmt::Error) }
#[inline(never)] pub fn s_str() -> &'static dyn Display { black_box(&"") }
#[inline(never)] pub fn d_unit_ref() -> &'static dyn Debug { black_box(&&()) }
