//! Roots of one group of writers; see `roots.rs`.
#[path = "../roots.rs"]
mod roots;
use roots::*;
#[path = "../filler.rs"]
mod filler;
entry! {
    E0 E0C u64;
}
element! {
    S0 S0C u64;
}
whole! {
    W0 W0C M64;
    W1 W1C N64;
}
keep! {
    K0 = <OrderPair as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K1 = <N64 as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K2 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<W<24>>>;
    K3 = <P<'static> as SerializeSeq>::serialize_element::<W<8>>;
    K4 = <Wide<1> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K5 = <Wide<2> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K6 = <Wide<3> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K7 = <Wide<4> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K8 = <Wide<5> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K9 = <Wide<6> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K10 = <Wide<7> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K11 = <Wide<8> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K12 = <Wide<9> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K13 = <Wide<10> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K14 = <Wide<11> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K15 = <Wide<12> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K16 = <Wide<13> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K17 = <Wide<14> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K18 = <Wide<15> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K19 = <Wide<16> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K20 = <Wide<17> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K21 = <Wide<18> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K22 = <Wide<19> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K23 = <Wide<20> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K24 = <Wide<21> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K25 = <Wide<22> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K26 = <Wide<23> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K27 = <Wide<24> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K28 = <Wide<25> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K29 = <Wide<26> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K30 = <Wide<27> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K31 = <Wide<28> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K32 = <Wide<29> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K33 = <Wide<30> as Serialize>::serialize::<&'static mut Pretty<'static>>;
}
fn main() {
    std::hint::black_box([&E0, &E0C, &S0, &S0C, &W0, &W0C, &W1, &W1C, &K0, &K1, &K2, &K3, &K4, &K5, &K6, &K7, &K8, &K9, &K10, &K11, &K12, &K13, &K14, &K15, &K16, &K17, &K18, &K19, &K20, &K21, &K22, &K23, &K24, &K25, &K26, &K27, &K28, &K29, &K30, &K31, &K32, &K33]);
    filler::all(std::env::args().count());
}
