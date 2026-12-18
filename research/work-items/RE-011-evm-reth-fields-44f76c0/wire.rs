//! MIT. MessagePack transaction input and access list field models.
//! Each adapter represents a separate unresolved direct call.
use rethp::*;
use rmp::encode::ValueWriteError;
use rmp_serde::encode::Error;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct Writer<'a> {
    _buf: &'a mut Vec<u8>,
    _flags: [u8; 2],
    human: bool,
    named: bool,
}
macro_rules! bridge {
 ($f:ident,$g:ident,($($arg:ident:$t:ty),*),$result:ty) => {
 unsafe extern "Rust" {safe fn $g($($arg:$t),*) -> $result;}
 #[inline(never)] fn $f($($arg:$t),*) -> $result { $g($($arg),*) }
 }
}
type R = Result<(), Error>;
bridge!(key,key_impl,(w:&mut Writer,s:&str),Result<(),ValueWriteError>);
bridge!(newtype,newtype_impl,(w:&mut Writer,k:&str,v:&Vec<AccessListItem>),R);
bridge!(hextext,hextext_impl,(v:&[u8]),String);
bridge!(binary,binary_impl,(w:&mut Writer,v:&[u8]),R);
#[inline(never)]
fn list_field(w: &mut Writer, v: &Vec<AccessListItem>) -> R {
    if w.named {
        key(w, "accessList")?;
    }
    newtype(w, "AccessList", v)
}
#[repr(C)]
pub struct Buffer {
    _word0: usize,
    data: *const u8,
    len: usize,
    _state: std::sync::atomic::AtomicPtr<()>,
}
#[inline(never)]
unsafe fn input_field(w: &mut Writer, k: &str, v: &Buffer) -> R {
    if w.named {
        key(w, k)?;
    }
    let data = || unsafe { std::slice::from_raw_parts(v.data, v.len) };
    if w.human {
        key(w, &hextext(data())).map_err(Into::into)
    } else {
        binary(w, data())
    }
}
/// Compilation root for the two internal field writers.
///
/// # Safety
/// Buffer data must name a readable slice for the duration of the call.
#[no_mangle]
pub unsafe fn fields(w: &mut Writer, k: &str, v: &Buffer, l: &Vec<AccessListItem>) -> R {
    input_field(w, k, v)?;
    list_field(w, l)
}
fn main() {
    for f in [fields as *const (), newtype as *const (), key as *const ()] {
        std::hint::black_box(f);
    }
}
