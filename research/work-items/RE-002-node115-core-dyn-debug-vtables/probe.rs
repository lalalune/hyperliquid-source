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
#[inline(never)] pub fn d_f64() -> &'static dyn Debug { black_box(&0f64) }
#[inline(never)] pub fn d_tfie() -> &'static dyn Debug { black_box(Box::leak(Box::new(u8::try_from(black_box(300u32)).unwrap_err()))) }
#[inline(never)] pub fn d_layout() -> &'static dyn Debug { black_box(Box::leak(Box::new(core::alloc::Layout::from_size_align(black_box(1), 3).unwrap_err()))) }
