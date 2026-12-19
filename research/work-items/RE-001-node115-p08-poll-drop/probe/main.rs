// Final crate of the probe, compiled by build.sh and never run. Each instance below is compared with a node #115
// FDE; the types come from the upstream stand-in crate dep.rs.
#![allow(non_camel_case_types, dead_code)]
use dep::*;
use std::hint::black_box;
use std::sync::Arc;
use std::task::Poll;

// Taking the address keeps an out-of-line function, as the node has.
pub fn keep<T>() { black_box(std::ptr::drop_in_place::<T> as unsafe fn(*mut T)); }
pub fn keep_clone<T: Clone>() { black_box(<T as Clone>::clone as fn(&T) -> T); }
#[inline(never)]
pub fn sink<T>(x: T) { drop(black_box(x)); }

fn main() {
    let n = black_box(3usize);
    // 0x2de7030: Poll<Result<Result<(), anyhow::Error>, JoinError>>.
    keep::<Poll<Result<Result<(), ThinError>, JoinError>>>();
    keep::<Poll<Result<Result<Vec<[u8; 20]>, ThinError>, JoinError>>>();
    // 0x15ae6e0 and 0x2e8a280: Arc::<Config>::make_mut, instantiated here, calls the upstream drop_slow.
    keep_config();
    black_box(Arc::<Config>::make_mut as fn(&mut Arc<Config>) -> &mut Config);
    let mut c = Connector::new();
    c.set_a(black_box(1));
    c.set_b(black_box(2));
    sink(c);
    // 0x2323810: <Vec<T> as Clone>::clone for T an owned byte buffer of three words.
    keep_clone::<Vec<String>>();
    keep_clone::<Vec<Vec<u8>>>();
    keep_clone::<Vec<std::path::PathBuf>>();
    keep_clone::<Vec<std::ffi::OsString>>();
    sink(black_box(vec![String::new(); n]).clone());
}
