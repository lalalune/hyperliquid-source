//! Keeps the formatters and the pieces of core's own formatting code that they stand next to.
mod jem_shim;
#[global_allocator]
static ALLOCATOR: jem_shim::JemShim = jem_shim::JemShim;

use std::collections::BTreeMap;
use std::fmt;
use std::hint::black_box;

#[derive(Debug, Clone)]
struct Fields {
    a: u8,
    b: Vec<u8>,
}

#[derive(Debug)]
struct Pair(u8, Fields);

struct Open(u8);

impl fmt::Debug for Open {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Open").field("a", &self.0).finish_non_exhaustive()
    }
}

fn main() {
    let fields = black_box(Fields { a: 1, b: vec![1] });
    let map: BTreeMap<u8, u8> = black_box([(1, 2)].into());
    println!("{:?} {:#?} {:?} {:#?} {map:?}", Pair(1, fields.clone()), Pair(1, fields), Open(1), Open(2));
    black_box((probe::table(), probe::one as *const (), probe::two as *const ()));
    black_box(base::show(&std::net::Ipv4Addr::LOCALHOST));
}
