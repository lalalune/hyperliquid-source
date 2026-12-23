//! Project-authored layout probes (MIT) for compiler drop glue in hl-node 115.
//! Every type here is a layout-equivalent stand-in, not the original node type.
use core::hint::black_box;
use std::iter::Peekable;
use std::sync::Arc;
use std::vec::IntoIter;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// A field whose drop is an out-of-line call that may panic.
pub struct D(pub u64);
impl Drop for D {
    #[inline(never)]
    fn drop(&mut self) {
        let p = black_box(self);
        if p.0 == 7 {
            panic!("probe");
        }
    }
}

/// `([u64; P], D, [u64; N])`: 8P + 8 + 8N bytes, align 8, drop work at offset 8P.
#[repr(C)]
pub struct E<const P: usize, const N: usize>(pub [u64; P], pub D, pub [u64; N]);
pub type E168 = E<2, 42>;
pub type V168 = Vec<E168>;

/// `([u64; P], Vec<E168>, [u64; N])`: the only drop work is a Vec of 0x168-byte elements at 8P.
#[repr(C)]
pub struct B<const P: usize, const N: usize>(pub [u64; P], pub V168, pub [u64; N]);

/// Arc first in declaration order; rustc places the niche-carrying B at offset 0, so the Arc
/// (after B) is dropped before B vector.
pub struct ArcRow<const P: usize, const N: usize> {
    pub a: Arc<String>,
    pub b: B<P, N>,
    pub z: u64,
}
pub type Row68 = ArcRow<4, 4>;
pub type Row78 = ArcRow<6, 4>;

/// A 135-value u32 tag: values 0x87 and 0x88 are free for `Option<Option<_>>`.
#[repr(u32)]
pub enum K {
    K0, K1, K2, K3, K4, K5, K6, K7, K8, K9, K10, K11, K12, K13, K14, K15, K16, K17, K18, K19, K20, K21, K22, K23, K24, K25, K26, K27, K28, K29, K30, K31, K32, K33, K34, K35, K36, K37, K38, K39, K40, K41, K42, K43, K44, K45, K46, K47, K48, K49, K50, K51, K52, K53, K54, K55, K56, K57, K58, K59, K60, K61, K62, K63, K64, K65, K66, K67, K68, K69, K70, K71, K72, K73, K74, K75, K76, K77, K78, K79, K80, K81, K82, K83, K84, K85, K86, K87, K88, K89, K90, K91, K92, K93, K94, K95, K96, K97, K98, K99, K100, K101, K102, K103, K104, K105, K106, K107, K108, K109, K110, K111, K112, K113, K114, K115, K116, K117, K118, K119, K120, K121, K122, K123, K124, K125, K126, K127, K128, K129, K130, K131, K132, K133, K134
}

/// 0x110-byte element with its tag at offset 0 and a destructor of its own.
#[repr(C)]
pub struct F110(pub K, pub [u64; 33]);
impl Drop for F110 {
    #[inline(never)]
    fn drop(&mut self) {
        let p = black_box(self);
        if p.1[0] == 7 {
            panic!("probe");
        }
    }
}
pub type It110 = IntoIter<F110>;
pub type Pk110 = Peekable<It110>;

#[inline(never)]
pub fn keep<T>() {
    let f: unsafe fn(*mut T) = core::ptr::drop_in_place::<T>;
    black_box(f);
}

/// Further owners of a `Vec<E168>`, so its drop glue keeps several callers.
pub struct Many<const P: usize>(pub [u64; P], pub V168, pub D);

/// Takes the addresses of a row drop and its vector drop in one function (one codegen unit).
#[inline(never)]
pub fn keep_pair<T, U>() {
    let f: unsafe fn(*mut T) = core::ptr::drop_in_place::<T>;
    let g: unsafe fn(*mut U) = core::ptr::drop_in_place::<U>;
    black_box((f, g));
}

pub fn run() {
    keep_pair::<Row68, V168>();
    keep_pair::<Row78, V168>();
    hl_core_p02_up::release(black_box(Arc::new(String::new())));
    keep::<V168>();
    keep::<Many<1>>();
    keep::<Many<2>>();
    keep::<Many<3>>();
    keep::<Many<4>>();
    keep::<Many<5>>();
    keep::<Vec<Row68>>();
    keep::<Vec<Row78>>();
    keep::<Row68>();
    keep::<Row78>();
    keep::<It110>();
    keep::<Pk110>();
}

fn main() {
    run();
}
