//! Unmodified Rust formatting functions and one cleanup selected by type.
//! Static function pointers retain the selected monomorphizations through ThinLTO.
use http::uri::Authority;
use serde_core::de::Expected;
use std::{error::Error, fmt, hint::black_box, task::Waker};

type F<T> = fn(&T, &mut fmt::Formatter<'_>) -> fmt::Result;
type Erased = dyn Error + Send + Sync + 'static;

#[no_mangle]
static DEBUG_BOX: F<Box<Erased>> = fmt::Debug::fmt;
#[no_mangle]
static DEBUG_REF: F<&Erased> = fmt::Debug::fmt;
#[no_mangle]
static EXPECTED_REF: F<&dyn Expected> = fmt::Display::fmt;
#[no_mangle]
static DISPLAY_REF: F<&Erased> = fmt::Display::fmt;
#[no_mangle]
static CLEANUP: unsafe fn(*mut Option<Waker>) = std::ptr::drop_in_place::<Option<Waker>>;
#[no_mangle]
static URI_AUTHORITY: F<&Authority> = fmt::Display::fmt;
#[no_mangle]
static DISPLAY_BOX_REF: F<&Box<Erased>> = fmt::Display::fmt;
#[no_mangle]
static DEBUG_BOX_REF: F<&Box<Erased>> = fmt::Debug::fmt;
#[no_mangle]
static EXPECTED_STR: F<&str> = Expected::fmt;

fn main() {
    black_box(&DEBUG_BOX);
    black_box(&DEBUG_REF);
    black_box(&EXPECTED_REF);
    black_box(&DISPLAY_REF);
    black_box(&CLEANUP);
    black_box(&URI_AUTHORITY);
    black_box(&DISPLAY_BOX_REF);
    black_box(&DEBUG_BOX_REF);
    black_box(&EXPECTED_STR);
}
