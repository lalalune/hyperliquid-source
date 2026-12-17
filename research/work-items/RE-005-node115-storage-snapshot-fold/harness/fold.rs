//! Storage snapshot conversion: each (key, body) row becomes a keyed or a plain node, chosen by one flag.
//! Names are chosen here. Sizes and offsets come from the #115 code; see README.md.
use std::hint::black_box as b;
extern crate jem_shim;
extern crate size_model;
#[global_allocator]
static G: jem_shim::JemShim = jem_shim::JemShim;

/// 168 bytes, recursive, so its drop glue stays a call. The vector sits in the middle so that the
/// output enum keeps a separate tag, as in the target.
#[repr(C)]
pub struct Node { a: [u64; 10], kids: Vec<Node>, c: [u64; 8] }
/// 176 bytes; dropping it drops the node at offset 0.
#[repr(C)]
pub struct R { node: Node, k: u64 }
/// 176 bytes; its drop glue drops three strings and a node vector.
pub struct B { s1: String, s2: String, v: Vec<Node>, s3: String, rest: [u64; 10] }
/// 200 bytes: the key at 0, the body at 0x18.
pub type In = ([u8; 20], B);
/// 208 bytes: tag at 0; keyed payload (key at 8, node at 0x20) or plain node at 8.
#[cfg(not(neg_fields))]
pub enum Out { A(([u8; 20], R)), B(R) }
#[cfg(neg_fields)]
pub enum Out { A([u8; 20], R), B(R) }

#[inline(never)]
pub fn conv(v: Vec<In>, flag: bool, f: fn(B) -> R) -> Vec<Out> {
    #[cfg(not(neg_fields))]
    let out = v.into_iter().map(|(addr, body)| if flag { Out::A((addr, f(body))) } else { Out::B(f(body)) }).collect();
    #[cfg(neg_fields)]
    let out = v.into_iter().map(|(addr, body)| if flag { Out::A(addr, f(body)) } else { Out::B(f(body)) }).collect();
    out
}

fn mk(x: B) -> R {
    b(x);
    b(R { node: Node { a: [0; 10], kids: Vec::new(), c: [0; 8] }, k: 0 })
}

fn main() {
    let f: fn(B) -> R = b(mk);
    let v: Vec<In> = b(Vec::new());
    b(conv(v, b(true), f));
}
