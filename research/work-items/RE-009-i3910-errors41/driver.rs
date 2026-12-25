// MIT. Compile-only comparison of anyhow's six-slot table and opaque drop thunks.
// The row layout follows the two focused RE-009-i3910 slot release probes.
#![allow(dead_code)]
#[cfg(jem)]
#[global_allocator]
static ALLOCATOR: jem_abi::Jemalloc = jem_abi::Jemalloc;

use anyhow::Error as Report;
use std::ptr::drop_in_place;

#[no_mangle]
pub fn hold_constructors() {
    std::hint::black_box([
        Report::msg::<String> as *const (),
        Report::new::<std::io::Error> as *const (),
        Report::new::<std::num::TryFromIntError> as *const (),
        Report::new::<std::fmt::Error> as *const (),
        Report::new::<shlex::QuoteError> as *const (),
        drop_in_place::<Report> as *const (),
        drop_in_place::<Error> as *const (),
        drop_in_place::<Row> as *const (),
        drop_in_place::<[Row]> as *const (),
        drop_in_place::<Vec<Row>> as *const (),
        drop_in_place::<std::vec::IntoIter<Row>> as *const (),
        drop_in_place::<Other> as *const (),
    ]);
}

// A differently typed drop through the same first slot. The entry alone cannot
// identify a receiver. Neither the owner nor this type is ever instantiated.
pub struct Other(std::ptr::NonNull<Header>);
struct Header(&'static unsafe fn(*mut Header));
impl Drop for Other {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { (*self.0.as_ref().0)(self.0.as_ptr()) }
    }
}

#[repr(u64)]
pub enum Error {
    Plain0,
    Plain1,
    Dynamic(Report),
    Owned3(String),
    Owned4(Vec<u8>),
}
#[repr(C)]
pub struct Row([u64; 7], Result<[u64; 4], Error>);
const _: () = assert!(std::mem::size_of::<Row>() == 96);

#[cfg(io)]
#[no_mangle]
pub fn hold_io() {
    std::hint::black_box(drop_in_place::<std::io::Error> as *const ());
}
