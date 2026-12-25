//! Storage snapshot row conversion that collects in place: each 200-byte (key, body) row becomes a
//! 200-byte keyed or plain node, chosen by one flag. Names are chosen here; sizes, offsets and drop
//! calls come from the #115 code (see README.md). MIT.
use std::hint::black_box as b;
extern crate jem_shim;
extern crate size_model;
#[global_allocator]
static G: jem_shim::JemShim = jem_shim::JemShim;

/// 168 bytes, recursive. Its drop glue is the 297-byte 0x230af10: three byte vectors and the child
/// nodes (field types as in RE-009-node115-storage-4of4-dec24-raw-equal-wave3).
pub struct Node { a: Vec<u8>, b: Vec<u8>, kids: Vec<Node>, c: Vec<u8>, pad: [u64; 9] }
/// 176 bytes; converted by the sibling 0x22b6070.
#[repr(C)]
pub struct R { node: Node, k: u64 }
/// 176 bytes; its drop glue drops three strings and a node vector.
pub struct B { s1: String, s2: String, v: Vec<Node>, s3: String, rest: [u64; 10] }
/// 200 bytes: the key at 0, the body at 0x18.
pub type In = ([u8; 20], B);
/// Tag at 0; keyed payload (key at 8, node at 0x20) or plain node at 8. 200 bytes for T = Node.
#[repr(u64)]
pub enum Out<T> { A(([u8; 20], T)), B(T) }

pub mod convert {
    use super::*;
    #[inline(never)]
    pub fn conv<T>(v: Vec<In>, flag: bool, f: fn(B) -> T) -> Vec<Out<T>> {
        v.into_iter().map(|(addr, body)| if flag { Out::A((addr, f(body))) } else { Out::B(f(body)) }).collect()
    }
}
fn nd() -> Node { Node { a: Vec::new(), b: Vec::new(), kids: Vec::new(), c: Vec::new(), pad: [0; 9] } }
pub mod callbacks {
    use super::*;
    pub fn mk(x: B) -> R { b(x); b(R { node: nd(), k: 0 }) }
    pub fn mk2(x: B) -> Node { b(x); b(nd()) }
}
// Other users of the body type and of sorting code: without them LLVM folds the body drop into the
// row drop, and the codegen units merge differently. They are build devices, not recovered code.
#[cfg(not(neg_nousers))]
pub mod users {
    pub mod p2 { use crate::*; #[inline(never)] pub fn f() { let v: Vec<B> = b(Vec::new()); for x in v { b(x.s1.len()); } } }
    pub mod p3 { use crate::*; #[inline(never)] pub fn f() { let v: Box<B> = b(None).unwrap(); b(v.s1.len()); } }
    pub mod p5 { use crate::*; #[inline(never)] pub fn f() { let v: Vec<In> = b(Vec::new()); let w: Vec<Node> = v.into_iter().map(|(_, x)| callbacks::mk2(x)).collect(); b(w); } }
    pub mod p9 { use crate::*; #[inline(never)] pub fn f() { let mut v: Vec<String> = b(Vec::new()); v.sort(); v.dedup(); let w: Vec<usize> = v.iter().map(|x| x.len()).collect(); b(w); b(v); } }
}
fn main() {
    let f: fn(B) -> R = b(callbacks::mk);
    let g: fn(B) -> Node = b(callbacks::mk2);
    b(convert::conv(b(Vec::new()), b(true), f));
    b(convert::conv(b(Vec::new()), b(true), f));
    b(convert::conv(b(Vec::new()), b(true), g));
    b(convert::conv(b(Vec::new()), b(true), g));
    #[cfg(not(neg_nousers))]
    { users::p2::f(); users::p3::f(); users::p5::f(); users::p9::f(); }
}
