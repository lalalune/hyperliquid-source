// SPDX-License-Identifier: MIT
// Independent dispatch model. Inner formatters are test doubles, not recovered URI parsers.
use std::{error::Error, fmt};
macro_rules! leaf {
    ($name:ident) => {
        #[derive(Debug)] pub struct $name;
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(stringify!($name)) }
        }
        impl Error for $name {}
    }
}
leaf!(InvalidStatusCode); leaf!(InvalidMethod); leaf!(InvalidHeaderName);
leaf!(InvalidHeaderValue); leaf!(MaxSizeReached);
macro_rules! payload {
    ($name:ident) => {
        #[derive(Debug)] pub struct $name(pub u8);
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f,"{}:{}",stringify!($name),self.0) }
        }
        impl Error for $name {}
    }
}
payload!(InvalidUri); payload!(InvalidUriParts);
pub enum Kind {
    StatusCode(InvalidStatusCode), Method(InvalidMethod), Uri(InvalidUri),
    UriParts(InvalidUriParts), HeaderName(InvalidHeaderName),
    HeaderValue(InvalidHeaderValue), MaxSizeReached(MaxSizeReached),
}
impl Kind {
    pub fn inner(&self) -> &(dyn Error + 'static) {
        match self {
            Self::StatusCode(e) => e, Self::Method(e) => e, Self::Uri(e) => e,
            Self::UriParts(e) => e, Self::HeaderName(e) => e,
            Self::HeaderValue(e) => e, Self::MaxSizeReached(e) => e,
        }
    }
}
#[repr(transparent)] pub struct VTable(*const ());
unsafe impl Sync for VTable {}
const fn vtable(e: &'static dyn Error) -> VTable {
    let (_,v):(*const (),*const ())=unsafe{std::mem::transmute(e)};
    VTable(v)
}
#[no_mangle] pub static DISPATCH_TABLE:[VTable;7]=[
    vtable(&InvalidStatusCode),vtable(&InvalidMethod),vtable(&InvalidUri(0)),
    vtable(&InvalidUriParts(0)),vtable(&InvalidHeaderName),
    vtable(&InvalidHeaderValue),vtable(&MaxSizeReached),
];
#[no_mangle] #[inline(never)]
pub fn dispatch(e: &Kind, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    // Target-specific rustc 1.95 layout, checked for all seven valid variants below.
    let p=e as *const Kind as *const u8;
    let inner: &dyn Error=unsafe {
        std::mem::transmute((p.add(1),DISPATCH_TABLE.get_unchecked(*p as usize).0))
    };
    fmt::Display::fmt(inner, f)
}
impl fmt::Display for Kind {
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result { dispatch(self,f) }
}
fn main() { println!("{}",std::hint::black_box(Kind::Uri(InvalidUri(0)))); }
#[cfg(test)] mod tests {
    use super::*;
    #[test] fn all_tags_and_payload_boundaries() {
        assert_eq!(std::mem::size_of::<Kind>(),2);
        let values=[Kind::StatusCode(InvalidStatusCode),Kind::Method(InvalidMethod),Kind::Uri(InvalidUri(0)),Kind::UriParts(InvalidUriParts(255)),Kind::HeaderName(InvalidHeaderName),Kind::HeaderValue(InvalidHeaderValue),Kind::MaxSizeReached(MaxSizeReached)];
        let names=["InvalidStatusCode","InvalidMethod","InvalidUri:0","InvalidUriParts:255","InvalidHeaderName","InvalidHeaderValue","MaxSizeReached"];
        for (i,e) in values.iter().enumerate() {
            assert_eq!(e.to_string(),names[i]);
            // Valid, constructed enum values only; invalid tags are outside the target ABI.
            assert_eq!(unsafe{*(e as *const Kind as *const u8)},i as u8);
            let (data,_):(*const u8,*const ())=unsafe{std::mem::transmute(e.inner())};
            assert_eq!(data as usize,e as *const Kind as usize+1);
        }
        for n in 0..=255u8 { assert_eq!(Kind::Uri(InvalidUri(n)).to_string(),format!("InvalidUri:{n}")); }
    }
    #[test] fn callback_error_propagates() {
        struct Refuse;
        impl fmt::Write for Refuse {fn write_str(&mut self,_:&str)->fmt::Result {Err(fmt::Error)}}
        for e in [Kind::Method(InvalidMethod),Kind::Uri(InvalidUri(0)),Kind::MaxSizeReached(MaxSizeReached)] {
            assert!(fmt::write(&mut Refuse,format_args!("{e}")).is_err());
        }
    }
}
