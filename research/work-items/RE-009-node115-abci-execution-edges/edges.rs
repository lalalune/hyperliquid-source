#![forbid(unsafe_code)]
use std::{hint::black_box, ptr::drop_in_place};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../../src/node115-abci/src/engine/archive_marker.rs"]
#[allow(dead_code)]
mod archive_marker;
#[inline(never)]
pub fn marker(dir: &String) {
    archive_marker::mark_directory(dir, |path| bridge::touch(path));
}
#[inline(never)]
fn publisher() -> String {
    "publisher valid_forever".to_string()
}

// Only the signatures, call boundaries and possibility of unwinding are modeled.
#[inline(never)]
pub fn build_path(name: &&str) -> String {
    assert!(black_box(true));
    black_box(name).to_string()
}
#[inline(never)]
#[track_caller]
pub fn write(item: &[u64; 8], path: &str) -> anyhow::Result<()> {
    black_box((item, path, std::panic::Location::caller()));
    assert!(black_box(true));
    black_box(Ok(()))
}
#[track_caller]
#[inline(never)]
pub fn publish(name: &&str, item: &[u64; 8]) {
    let path = build_path(name);
    write(item, &path).unwrap();
}

// Layout witnesses for drop glue. Non-owning fields and concrete types unknown.
#[repr(C)]
struct Payload(Vec<u8>, String, u64, u64, [u8; 32], [u8; 32]);
type Failure = (String, Option<Vec<String>>);
#[repr(C)]
struct Value {
    opaque: [u32; 15],
    signer: [u8; 20],
    tail: u64,
}
type Iter<'a> = std::collections::btree_map::Iter<'a, [u8; 20], Value>;
const _: () = assert!(size_of::<Payload>() == 128 && size_of::<Value>() == 88);
fn main() {
    black_box(marker as *const ());
    black_box(publisher());
    black_box(anyhow::__private::format_err as *const ());
    black_box(drop_in_place::<Payload> as *const ());
    black_box(drop_in_place::<Option<Payload>> as *const ());
    black_box(drop_in_place::<Failure> as *const ());
    black_box(<Iter as Iterator>::next as *const ());
    black_box(build_path as *const ());
    black_box(write as *const ());
    black_box(publish as *const ());
    publish(black_box(&"visor_abci_state"), black_box(&[0; 8]));
}
