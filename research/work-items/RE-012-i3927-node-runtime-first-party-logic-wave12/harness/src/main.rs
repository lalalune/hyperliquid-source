#![forbid(unsafe_code)]
#![allow(dead_code, unused_variables)]

use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;
use std::mem::ManuallyDrop;
use std::num::NonZeroU64;
use std::sync::Arc;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[repr(u64)]
#[derive(Clone, Copy)]
enum Niche2 {
    A = 0,
    B = 1,
}

#[repr(u8)]
#[derive(Clone, Copy)]
enum SmallNiche3 {
    V0=0,V1=1,V2=2,V3=3,V4=4,V5=5,V6=6,V7=7,V8=8,V9=9,V10=10,V11=11,V12=12,V13=13,V14=14,V15=15,
    V16=16,V17=17,V18=18,V19=19,V20=20,V21=21,V22=22,V23=23,V24=24,V25=25,V26=26,V27=27,V28=28,V29=29,V30=30,V31=31,
    V32=32,V33=33,V34=34,V35=35,V36=36,V37=37,V38=38,V39=39,V40=40,V41=41,V42=42,V43=43,V44=44,V45=45,V46=46,V47=47,
    V48=48,V49=49,V50=50,V51=51,V52=52,V53=53,V54=54,V55=55,V56=56,V57=57,V58=58,V59=59,V60=60,V61=61,V62=62,V63=63,
    V64=64,V65=65,V66=66,V67=67,V68=68,V69=69,V70=70,V71=71,V72=72,V73=73,V74=74,V75=75,V76=76,V77=77,V78=78,V79=79,
    V80=80,V81=81,V82=82,V83=83,V84=84,V85=85,V86=86,V87=87,V88=88,V89=89,V90=90,V91=91,V92=92,V93=93,V94=94,V95=95,
    V96=96,V97=97,V98=98,V99=99,V100=100,V101=101,V102=102,V103=103,V104=104,V105=105,V106=106,V107=107,V108=108,V109=109,V110=110,V111=111,
    V112=112,V113=113,V114=114,V115=115,V116=116,V117=117,V118=118,V119=119,V120=120,V121=121,V122=122,V123=123,V124=124,V125=125,V126=126,V127=127,
    V128=128,V129=129,V130=130,V131=131,V132=132,V133=133,V134=134,V135=135,V136=136,V137=137,V138=138,V139=139,V140=140,V141=141,V142=142,V143=143,
    V144=144,V145=145,V146=146,V147=147,V148=148,V149=149,V150=150,V151=151,V152=152,V153=153,V154=154,V155=155,V156=156,V157=157,V158=158,V159=159,
    V160=160,V161=161,V162=162,V163=163,V164=164,V165=165,V166=166,V167=167,V168=168,V169=169,V170=170,V171=171,V172=172,V173=173,V174=174,V175=175,
    V176=176,V177=177,V178=178,V179=179,V180=180,V181=181,V182=182,V183=183,V184=184,V185=185,V186=186,V187=187,V188=188,V189=189,V190=190,V191=191,
    V192=192,V193=193,V194=194,V195=195,V196=196,V197=197,V198=198,V199=199,V200=200,V201=201,V202=202,V203=203,V204=204,V205=205,V206=206,V207=207,
    V208=208,V209=209,V210=210,V211=211,V212=212,V213=213,V214=214,V215=215,V216=216,V217=217,V218=218,V219=219,V220=220,V221=221,V222=222,V223=223,
    V224=224,V225=225,V226=226,V227=227,V228=228,V229=229,V230=230,V231=231,V232=232,V233=233,V234=234,V235=235,V236=236,V237=237,V238=238,V239=239,
    V240=240,V241=241,V242=242,V243=243,V244=244,V245=245,V246=246,V247=247,V248=248,V249=249,V250=250,V251=251,V252=252,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct K8<const ID: usize>(u64);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct K4<const ID: usize>(u32);

#[repr(C)]
struct NoUnwTag<const ID: usize, const BYTES: usize> {
    pad: [u8; BYTES],
}
impl<const ID: usize, const BYTES: usize> Drop for NoUnwTag<ID, BYTES> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box((ID, self));
    }
}

#[repr(C, align(8))]
struct DropNiche2<const ID: usize, const BYTES: usize> {
    n: Niche2,
    pad: [u8; BYTES],
}
impl<const ID: usize, const BYTES: usize> Drop for DropNiche2<ID, BYTES> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("unreachable unwind marker");
        }
        black_box((ID, self));
    }
}

#[repr(C, align(8))]
struct DropChar<const ID: usize, const BYTES: usize> {
    c: char,
    pad0: u32,
    pad: [u8; BYTES],
}
impl<const ID: usize, const BYTES: usize> Drop for DropChar<ID, BYTES> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("unreachable unwind marker");
        }
        black_box((ID, self));
    }
}

#[repr(C, align(8))]
struct DropNz<const ID: usize, const BYTES: usize> {
    nz: NonZeroU64,
    pad: [u8; BYTES],
}
impl<const ID: usize, const BYTES: usize> Drop for DropNz<ID, BYTES> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("unreachable unwind marker");
        }
        black_box((ID, self));
    }
}

#[repr(C, align(8))]
struct DropSmall3<const ID: usize, const BYTES: usize> {
    n: SmallNiche3,
    pad0: [u8; 7],
    pad: [u8; BYTES],
}
impl<const ID: usize, const BYTES: usize> Drop for DropSmall3<ID, BYTES> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("unreachable unwind marker");
        }
        black_box((ID, self));
    }
}

#[inline(never)]
fn pin<T: ?Sized>() -> usize {
    let f: fn(*mut T) = |p| {
        black_box(p);
    };
    black_box(std::ptr::drop_in_place::<T> as *const () as usize ^ (f as usize))
}

#[inline(never)]
fn keep_bt_next<K: Ord, V>(mut it: btree_map::IntoIter<K, V>) {
    let _ = black_box(it.next());
    std::mem::forget(it);
}

#[inline(never)]
fn keep_bt_iter<K: Ord, V>(m: BTreeMap<K, V>) {
    for kv in m.into_iter() {
        black_box(kv);
    }
}

// =========================================================================
// 21 VERIFIED 0-DIFF WAVE 12 TEMPLATES (42 FDEs, 15,252 B)
// =========================================================================
enum VecOrBTree40 {
    V(Vec<[u8; 40]>, u64),
    M(BTreeMap<K8<1>, [u8; 16]>),
}
struct S187 {
    n: [Niche2; 22],
    f: VecOrBTree40,
}

struct S456Elem {
    n1: Niche2,
    n2: Niche2,
    n3: Niche2,
    v: Vec<[u8; 0x98]>,
}
enum S456 {
    BTree(btree_map::IntoIter<K4<1>, Vec<[u8; 0x98]>>),
    VecDeq(vec_deque::IntoIter<S456Elem>),
}

struct S449Elem {
    s: String,
    k: [u64; 2],
}
enum S449 {
    BTree(btree_map::IntoIter<[u64; 2], String>),
    VecDeq(vec_deque::IntoIter<S449Elem>),
}

struct S433Val {
    n: Niche2,
    s: String,
}
struct S433Elem {
    k: Niche2,
    v: S433Val,
}
enum S433 {
    BTree(btree_map::IntoIter<u64, S433Val>),
    VecDeq(vec_deque::IntoIter<S433Elem>),
}

#[repr(C, u32)]
enum Opt32PairC {
    A([u8; 0x20], Option<Vec<[u8; 32]>>) = 0,
    B([u8; 0x20], Option<Vec<[u8; 32]>>) = 1,
}
#[repr(C)]
struct ArmHalfFront<const ID: usize, const P0: usize> {
    pad0: [u8; P0],
    p: Option<Opt32PairC>,
    pad1: [u8; 0x48],
}
#[repr(C)]
struct ArmHalfTail {
    pad: [u8; 0x50],
    n: Niche2,
}
struct ArmHalf<const ID: usize, const P0: usize> {
    v: Option<Vec<[u8; 32]>>,
    front: ArmHalfFront<ID, P0>,
    tail: ArmHalfTail,
}
#[repr(u64)]
#[derive(Clone, Copy)]
enum Inner2Tag {
    X = 0,
    Y = 1,
}
#[repr(C)]
struct ArmVecsWithTag<const ID: usize, const P0: usize> {
    tag: Inner2Tag,
    h1: ArmHalf<ID, P0>,
    h2: ArmHalf<ID, P0>,
    extra: u64,
}
enum TriStr {
    S(String),
    None1,
    None2,
}
#[repr(C)]
struct Arm4 {
    pad0: [u8; 0x10],
    s1: String,
    pad1: [u8; 0x50],
    s2: TriStr,
}
struct Elem632NoUnw {
    n: NoUnwTag<10, 0x278>,
}
struct Elem648NoUnw {
    n: NoUnwTag<10, 0x288>,
}
struct Elem632Unw {
    u: dep::UnwTag<10, 0x278>,
}
struct Elem648Unw {
    u: dep::UnwTag<10, 0x288>,
}
#[repr(C)]
struct Arm7A<const ID: usize> {
    s1: String,
    pad1: u64,
    s2: String,
    pad2: u64,
    s3: String,
    s4: String,
}
#[repr(C)]
struct Arm7B<const ID: usize> {
    s1: String,
    s2: String,
    pad: u64,
    t1: dep::UnwTag<11, 24>,
    t2: dep::UnwTag<11, 24>,
}
enum Arm7Inner<const ID: usize> {
    A(Arm7A<ID>),
    Empty1,
    B(Arm7B<ID>),
    Empty2,
}
struct Deq48U64<const ID: usize> {
    n1: Niche2,
    n2: Niche2,
    n3: Niche2,
    v: Vec<u64>,
}
enum Arm10DeqOrBTree<const ID: usize> {
    D(VecDeque<Deq48U64<ID>>),
    M(BTreeMap<K4<ID>, Vec<u64>>),
}

enum S1282 {
    V2,
    V3(dep::UnwTag<13, 16>),
    V4(Arm4),
    V5(Vec<Elem632NoUnw>),
    V6(Niche2, ArmHalf<1, 0x28>, ArmHalf<1, 0x28>),
    V7(Arm7Inner<1>),
    V8(Niche2, ArmHalf<1, 0x28>, ArmHalf<1, 0x28>),
    V01(ArmVecsWithTag<1, 0x28>),
    V10(Arm10DeqOrBTree<10>),
}
enum S1282b {
    V2,
    V3(dep::UnwTag<13, 16>),
    V4(Arm4),
    V5(Vec<Elem648NoUnw>),
    V6(Niche2, ArmHalf<4, 0x30>, ArmHalf<4, 0x30>),
    V7(Arm7Inner<4>),
    V8(Niche2, ArmHalf<4, 0x30>, ArmHalf<4, 0x30>),
    V01(ArmVecsWithTag<4, 0x30>),
    V10(Arm10DeqOrBTree<13>),
}
enum S1363 {
    V2,
    V3(dep::UnwTag<13, 16>),
    V4(Arm4),
    V5(Vec<Elem632Unw>),
    V6(Niche2, ArmHalf<2, 0x28>, ArmHalf<2, 0x28>),
    V7(Arm7Inner<2>),
    V8(Niche2, ArmHalf<2, 0x28>, ArmHalf<2, 0x28>),
    V01(ArmVecsWithTag<2, 0x28>),
    V10(Arm10DeqOrBTree<11>),
}
enum S1363b {
    V2,
    V3(dep::UnwTag<13, 16>),
    V4(Arm4),
    V5(Vec<Elem648Unw>),
    V6(Niche2, ArmHalf<5, 0x30>, ArmHalf<5, 0x30>),
    V7(Arm7Inner<5>),
    V8(Niche2, ArmHalf<5, 0x30>, ArmHalf<5, 0x30>),
    V01(ArmVecsWithTag<5, 0x30>),
    V10(Arm10DeqOrBTree<14>),
}

#[repr(C)]
struct S245V01 {
    tag: Inner2Tag,
    pad: u64,
    s1: String,
    s2: Option<String>,
    s3: Option<String>,
}
enum S245 {
    N0(Option<String>),
    N1(Option<String>),
    N2(String, String),
    N3(String),
    N4,
    N5,
    N6,
    N7,
    N8(String),
    N9(String),
    N10(String, String),
    N11(String, String),
    V01(S245V01),
    N13,
}

#[inline(never)]
fn drop_val_u64(v: u64) {
    if black_box(false) {
        panic!("unreachable unwind marker");
    }
    black_box(v);
}
#[repr(transparent)]
struct S376ValDrop(NonZeroU64);
impl Drop for S376ValDrop {
    #[inline]
    fn drop(&mut self) {
        drop_val_u64(self.0.get());
    }
}
#[repr(C)]
struct S376StrPad {
    s: String,
    pad: u64,
}
struct S376OptPay {
    a: Arc<dep::ArcPayD>,
    sp: S376StrPad,
}
struct S376 {
    b: S376ValDrop,
    f2: DropNz<43, 0x18>,
    f0: DropNiche2<40, 0x2d8>,
    a1: Arc<dep::ArcPayB>,
    a2: Arc<dep::ArcPayC>,
    f6: DropChar<41, 0x70>,
    opt: Option<S376OptPay>,
}

struct S193(
    Arc<dep::ArcPayA>,
    Arc<dep::ArcPayB>,
    Arc<dep::ArcPayC>,
    Arc<dep::ArcPayD>,
);

struct S210 {
    a1: Arc<dep::ArcPayA>,
    a2: Arc<dep::ArcPayB>,
    f3: DropChar<61, 0x18>,
    a4: Arc<dep::ArcPayC>,
    f5: DropNiche2<60, 0x70>,
}

#[repr(C)]
struct S248OptPay {
    pad: [u64; 5],
    a1: Arc<dep::ArcPayE>,
    a2: Arc<dep::ArcPayF>,
}
#[repr(u8)]
enum S248Opt {
    Some(S248OptPay) = 0,
    None1 = 1,
    None2 = 2,
}
struct S248 {
    f1: DropSmall3<63, 0x20>,
    f2: DropNiche2<62, 0x258>,
    a3: Arc<dep::ArcPayC>,
    opt4: S248Opt,
}

#[repr(C)]
struct S199Elem {
    s: String,
    a: Arc<dep::ArcPayA>,
    pad: u64,
}
#[repr(C)]
struct S199Pay {
    e1: S199Elem,
    e2: S199Elem,
    e3: S199Elem,
}
struct S199(Option<S199Pay>);

#[repr(C)]
struct Elem136Out {
    u1: dep::UnwTag<67, 0x28>,
    u2: dep::UnwTag<68, 0x30>,
    u3: dep::UnwTag<69, 0x30>,
}
enum S206Enum {
    V(Vec<Elem136Out>),
    Other(dep::UnwTag<70, 16>),
}
#[repr(C)]
struct S206U {
    s: String,
    u1: dep::UnwTag<71, 0x30>,
    u2: dep::UnwTag<80, 0x30>,
    u3: dep::UnwTag<81, 0x38>,
}
struct S206Pay {
    s: String,
    e: S206Enum,
    u: S206U,
}
struct S206(Option<S206Pay>);

struct Elem160NoUnw {
    n: NoUnwTag<72, 0xa0>,
}
#[repr(C)]
struct Elem112Out {
    u1: dep::UnwTag<73, 0x20>,
    u2: dep::UnwTag<74, 0x28>,
    u3: dep::UnwTag<75, 0x28>,
}
struct Elem80Unw {
    u: dep::UnwTag<76, 0x50>,
}
#[repr(C)]
struct S353 {
    pad: [u64; 2],
    v1: Vec<Elem160NoUnw>,
    v2: Vec<Elem112Out>,
    v3: Vec<Elem80Unw>,
}

#[repr(C, align(16))]
struct S258Val {
    s: String,
    pad: u64,
}
#[repr(C)]
struct Elem56Out {
    u1: dep::UnwTag<77, 0x10>,
    u2: dep::UnwTag<78, 0x10>,
    u3: dep::UnwTag<79, 0x18>,
}
enum S258 {
    BTree(btree_map::IntoIter<String, S258Val>),
    Vec(Vec<Elem56Out>),
}

#[repr(C)]
struct S255bElem {
    pad: [u64; 4],
    a: Arc<dep::ArcPayG>,
}
struct S255b(Option<Vec<S255bElem>>);

#[repr(C)]
struct Elem32Out {
    u1: dep::UnwTag<86, 8>,
    u2: dep::UnwTag<87, 8>,
    u3: dep::UnwTag<88, 16>,
}
enum S163Enum {
    V(Vec<Elem32Out>),
    Other(dep::UnwTag<89, 16>),
}
#[repr(C)]
struct S163 {
    pad0: u64,
    e: S163Enum,
    pad1: [u64; 5],
    g: dep::GotDrop40B,
    u: dep::UnwTag<3, 0x2a0>,
}

#[repr(C)]
struct S206bVal {
    pad: [u8; 0x68],
}
impl Drop for S206bVal {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("unreachable unwind marker");
        }
        black_box(self);
    }
}
enum S206b {
    BTree(btree_map::IntoIter<u64, S206bVal>),
    Vec(Vec<Elem112Out>),
}

#[repr(C)]
struct S167NoUnwOpt {
    opt: Option<ManuallyDrop<String>>,
    pad: [u8; 0x30],
}
impl Drop for S167NoUnwOpt {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}
enum S167Inner {
    A(Vec<[u8; 72]>, Vec<[u8; 72]>),
    B(S167NoUnwOpt),
    C(Box<[u8; 0x1830]>),
}
#[repr(C)]
struct S167Pay {
    pad: [u64; 2],
    s: String,
    inner: S167Inner,
}
enum S167 {
    Some(S167Pay),
    None1,
    None2,
}

fn main() {
    dep::exercise_dep();
    let mut acc = 0usize;
    acc ^= pin::<S187>();
    acc ^= pin::<S456>();
    acc ^= pin::<S449>();
    acc ^= pin::<S433>();
    acc ^= pin::<S1282>();
    acc ^= pin::<S1282b>();
    acc ^= pin::<S1363>();
    acc ^= pin::<S1363b>();
    acc ^= pin::<S245>();
    acc ^= pin::<S376>();
    acc ^= pin::<S376OptPay>();
    acc ^= pin::<S193>();
    acc ^= pin::<S210>();
    acc ^= pin::<S248>();
    acc ^= pin::<S248Opt>();
    acc ^= pin::<S199>();
    acc ^= pin::<S199Elem>();
    acc ^= pin::<S206>();
    acc ^= pin::<S206U>();
    acc ^= pin::<S353>();
    acc ^= pin::<Vec<Elem80Unw>>();
    acc ^= pin::<S258>();
    acc ^= pin::<S255b>();
    acc ^= pin::<S163>();
    acc ^= pin::<S206b>();
    acc ^= pin::<S206bVal>();
    acc ^= pin::<S167>();
    acc ^= pin::<S167NoUnwOpt>();
    keep_bt_iter(BTreeMap::<K8<1>, [u8; 16]>::new());
    keep_bt_next(BTreeMap::<u64, S206bVal>::new().into_iter());
    println!("{acc}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_niche_packed_enum_sizes_and_drops() {
        assert_eq!(std::mem::size_of::<S1282>(), std::mem::size_of::<S1363>());
        assert_eq!(std::mem::size_of::<S1282b>(), std::mem::size_of::<S1363b>());
        assert!(std::mem::size_of::<S1282b>() > std::mem::size_of::<S1282>());
        let v1 = S1282::V4(Arm4 {
            pad0: [0; 0x10],
            s1: String::from("a"),
            pad1: [0; 0x50],
            s2: TriStr::S(String::from("b")),
        });
        let v2 = S245::N2(String::from("x"), String::from("y"));
        drop(v1);
        drop(v2);
    }

    #[test]
    fn test_field_layouts_for_s376_s210_s248_s206() {
        assert_eq!(std::mem::offset_of!(S376, f0), 0x0);
        assert_eq!(std::mem::offset_of!(S376, opt), 0x2e0);
        assert_eq!(std::mem::offset_of!(S376, f6), 0x308);
        assert_eq!(std::mem::offset_of!(S376, b), 0x380);
        assert_eq!(std::mem::offset_of!(S376, f2), 0x388);
        assert_eq!(std::mem::offset_of!(S376, a1), 0x3a8);
        assert_eq!(std::mem::offset_of!(S376, a2), 0x3b0);
        assert_eq!(std::mem::offset_of!(S210, f5), 0x0);
        assert_eq!(std::mem::offset_of!(S210, f3), 0x78);
        assert_eq!(std::mem::offset_of!(S210, a1), 0x98);
        assert_eq!(std::mem::offset_of!(S210, a2), 0xa0);
        assert_eq!(std::mem::offset_of!(S210, a4), 0xa8);
        assert_eq!(std::mem::offset_of!(S248, f2), 0x0);
        assert_eq!(std::mem::offset_of!(S248, opt4), 0x260);
        assert_eq!(std::mem::offset_of!(S248, f1), 0x2a0);
        assert_eq!(std::mem::offset_of!(S248, a3), 0x2c8);
        assert_eq!(std::mem::offset_of!(S206Pay, s), 0x0);
        assert_eq!(std::mem::offset_of!(S206Pay, u), 0x18);
        assert_eq!(std::mem::offset_of!(S206Pay, e), 0xc8);
    }

    #[test]
    fn test_iterator_and_container_drops() {
        let mut m = BTreeMap::new();
        m.insert(K8::<1>(7), [3u8; 16]);
        let s187 = S187 {
            n: [Niche2::A; 22],
            f: VecOrBTree40::M(m),
        };
        drop(s187);

        let mut b2 = BTreeMap::new();
        b2.insert(
            String::from("k"),
            S258Val {
                s: String::from("v"),
                pad: 0,
            },
        );
        drop(S258::BTree(b2.into_iter()));

        let s193 = S193(
            Arc::new(dep::ArcPayA(vec![1])),
            Arc::new(dep::ArcPayB(vec![2])),
            Arc::new(dep::ArcPayC(vec![3])),
            Arc::new(dep::ArcPayD(vec![4])),
        );
        drop(s193);
    }
}
