#![allow(dead_code)]
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
use std::ptr::drop_in_place;
enum E {
    Marker(std::io::Error),
    Data(std::io::Error),
    Mismatch(u8),
    Range,
    Length(u32),
    Text(String),
    Syntax(String),
    Utf8(std::str::Utf8Error),
    Depth,
}
#[repr(u32)]
enum Big {
    C = 2,
    A(Pair) = 0,
}
#[repr(C)]
struct Pair(
    [u64; 9],
    Vec<u64>,
    [u64; 2],
    Option<Vec<[u64; 4]>>,
    [u64; 16],
);
fn main() {
    std::hint::black_box((
        drop_in_place::<Result<Vec<(Vec<[u64; 4]>, [u64; 3])>, E>> as unsafe fn(*mut _),
        drop_in_place::<Result<Vec<(String, [u64; 4])>, E>> as unsafe fn(*mut _),
        drop_in_place::<Result<Vec<(String, String)>, E>> as unsafe fn(*mut _),
        drop_in_place::<Result<Vec<[u8; 22]>, E>> as unsafe fn(*mut _),
        drop_in_place::<Result<Vec<Big>, E>> as unsafe fn(*mut _),
        drop_in_place::<Result<Raw, E>> as unsafe fn(*mut _),
        drop_in_place::<Result<Two, E>> as unsafe fn(*mut _),
        drop_in_place::<Result<Four, E>> as unsafe fn(*mut _),
        drop_in_place::<Result<Five, E>> as unsafe fn(*mut _),
        drop_in_place::<Result<Optional, E>> as unsafe fn(*mut _),
        drop_in_place::<Result<Many, E>> as unsafe fn(*mut _),
        drop_in_place::<Result<WithSide, E>> as unsafe fn(*mut _),
        drop_in_place::<Result<WithSideBig, E>> as unsafe fn(*mut _),
        drop_in_place::<std::io::Error> as unsafe fn(*mut _),
    ));
}
#[repr(C)]
struct Raw(Vec<[u64; 4]>, [u64; 2]);
#[repr(C)]
struct Two(Vec<[u64; 9]>, String);
#[repr(C)]
struct Four(u64, String, u64, String, u64, String, String);
#[repr(C)]
struct Five(Four, [u64; 4], String);
#[repr(C)]
struct Optional(u64, Option<Vec<[u64; 3]>>);
#[repr(C)]
struct Many([u64; 3], Vec<(String, [u64; 5])>);
#[repr(C)]
struct WithSide(u64, Variant);
#[repr(u32)]
enum Variant {
    A([u64; 1], Option<String>, u64),
    B([u64; 1], Option<String>, u64),
}
#[repr(C)]
struct WithSideBig(u64, Other);
#[repr(C)]
struct Both([u64; 5], Vec<u64>, [u64; 2], Option<Vec<[u64; 4]>>);
#[repr(u32)]
enum Other {
    A(Both),
    B(Both),
}
