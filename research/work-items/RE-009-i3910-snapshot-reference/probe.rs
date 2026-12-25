//! Node #115 snapshot selectors. Adapted from the RE-009-i3910-storage-dec24-snapshot-convert
//! probe and the Storage ownership projection. Only compiler output is used. MIT.
#![forbid(unsafe_code)]
use std::hint::black_box as b;
extern crate jem_shim;
#[global_allocator]
static G: jem_shim::JemShim = jem_shim::JemShim;

// The recursive 168-byte payload is the Storage Record.
pub mod snapshot;
use snapshot::Record as Node;
/// The 208-byte output carries this 176-byte payload.
#[repr(C)]
pub struct R {
    node: Node,
    k: u64,
}
/// The input body owns three strings and a vector of recursive records.
pub struct B {
    s1: String,
    s2: String,
    v: Vec<Node>,
    s3: String,
    rest: [u64; 10],
}
/// The 200-byte input holds a key at 0 and the body at 0x18.
pub type In = ([u8; 20], B);
/// Tag 0 selects the key at 8 and node at 0x20. Tag 1 selects the node at 8.
#[cfg_attr(not(neg_niche), repr(u64))]
pub enum Out<T> {
    A(([u8; 20], T)),
    B(T),
}

pub mod convert {
    use super::*;
    #[inline(never)]
    pub fn conv<T>(v: Vec<In>, flag: bool, f: fn(B) -> T) -> Vec<Out<T>> {
        v.into_iter()
            .map(|(addr, body)| {
                if flag {
                    Out::A((addr, f(body)))
                } else {
                    Out::B(f(body))
                }
            })
            .collect()
    }
    /// The converter's callers share its codegen unit, so LLVM knows them all (see README.md).
    #[inline(never)]
    #[cfg(not(neg_far_caller))]
    pub fn drive(x: Vec<In>, y: Vec<In>, flag: bool, f: fn(B) -> R, g: fn(B) -> Node) {
        b(conv(b(Vec::new()), flag, f));
        b(conv(x, flag, f));
        b(conv(b(Vec::new()), flag, g));
        b(conv(y, flag, g));
    }
}
fn nd() -> Node {
    Node::default()
}
pub mod callbacks {
    use super::*;
    pub fn mk(x: B) -> R {
        b(x);
        b(R { node: nd(), k: 0 })
    }
    pub fn mk2(x: B) -> Node {
        b(x);
        b(nd())
    }
}
// Additional users keep the body destructor separate and influence codegen partitioning.
#[cfg(not(neg_nousers))]
pub mod users {
    pub mod p2 {
        use crate::*;
        #[inline(never)]
        pub fn f() {
            let v: Vec<B> = b(Vec::new());
            for x in v {
                b(x.s1.len());
            }
        }
    }
    pub mod p3 {
        use crate::*;
        #[inline(never)]
        pub fn f() {
            let v: Box<B> = b(None).unwrap();
            b(v.s1.len());
        }
    }
    pub mod p5 {
        use crate::*;
        #[inline(never)]
        pub fn f() {
            let v: Vec<In> = b(Vec::new());
            let w: Vec<Node> = v.into_iter().map(|(_, x)| callbacks::mk2(x)).collect();
            b(w);
        }
    }
    pub mod p9 {
        use crate::*;
        #[inline(never)]
        pub fn f() {
            let mut v: Vec<String> = b(Vec::new());
            v.sort();
            v.dedup();
            let w: Vec<usize> = v.iter().map(|x| x.len()).collect();
            b(w);
            b(v);
        }
    }
}
// Vec::with_capacity and IntoIter users that only fill the raw_vec and into_iter codegen units.
macro_rules! fillers { ($($w:ident $t:ty, $n:literal;)* | $($j:ident $k:literal)*) => {
    $(pub mod $w { use crate::*; #[inline(never)] pub fn f(n: usize) -> Vec<[$t; $n]> { let mut v = Vec::with_capacity(n); v.extend(b(&[[0; $n]][..])); v } })*
    $(pub mod $j { use crate::*; #[inline(never)] pub fn f(v: Vec<(String, [u64; $k])>) { for x in v { b(&x); } } })*
    fn fill() { $(b($w::f(b(1)));)* $($j::f(b(Vec::new()));)* }
} }
#[cfg(not(neg_nofill))]
fillers! { w0 u64, 3; w1 u16, 4; | j0 1 j1 2 j2 3 j3 4 j4 5 j5 6 j6 7 j7 8 j8 9 j9 10 }
const _: () = {
    assert!(size_of::<Node>() == 168);
    assert!(size_of::<B>() == 176);
    assert!(size_of::<In>() == 200);
    assert!(size_of::<R>() == 176);
    #[cfg(not(neg_niche))]
    assert!(size_of::<Out<Node>>() == 200 && size_of::<Out<R>>() == 208);
};

fn main() {
    // These distinct capacity and alignment classes prevent specialization of
    // RawVec's generic reserve and growth helpers in a small standalone link.
    {
        let mut v: Vec<()> = b(Vec::new());
        v.reserve(b(1));
        b(v);
    }
    {
        let mut v: Vec<u8> = b(Vec::new());
        v.reserve(b(1));
        b(v);
    }
    #[cfg(neg_small)]
    {
        let mut v: Vec<Aligned> = b(Vec::new());
        v.reserve(b(1));
        b(v);
    }
    #[cfg(neg_align)]
    {
        let mut v: Vec<[u8; 1025]> = b(Vec::new());
        v.reserve(b(1));
        b(v);
    }
    #[cfg(not(any(neg_small, neg_align)))]
    {
        let mut v: Vec<[Aligned; 33]> = b(Vec::new());
        v.reserve(b(1));
        b(v);
    }
    #[cfg(not(neg_nofill))]
    fill();
    let f: fn(B) -> R = b(callbacks::mk);
    let g: fn(B) -> Node = b(callbacks::mk2);
    #[cfg(not(neg_far_caller))]
    convert::drive(b(Vec::new()), b(Vec::new()), b(true), f, g);
    #[cfg(neg_far_caller)]
    {
        b(convert::conv(b(Vec::new()), b(true), f));
        b(convert::conv(b(Vec::new()), b(true), f));
        b(convert::conv(b(Vec::new()), b(true), g));
        b(convert::conv(b(Vec::new()), b(true), g));
    }
    #[cfg(not(neg_nousers))]
    {
        users::p2::f();
        users::p3::f();
        users::p5::f();
        users::p9::f();
    }
}

#[repr(align(32))]
struct Aligned(u64);
