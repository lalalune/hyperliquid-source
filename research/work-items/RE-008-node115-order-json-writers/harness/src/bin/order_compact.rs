//! Roots of one group of writers; see `roots.rs`.
#[path = "../roots.rs"]
mod roots;
use roots::*;
#[path = "../filler.rs"]
mod filler;
entry! {
    E0 E0C order::Other4;
    E1 E1C VecDeque<W<24>>;
    E2 E2C VecDeque<W<4>>;
    E3 E3C VecDeque<(Time, OraclePxs)>;
    E4 E4C order::Tpsl;
    E5 E5C String;
    E6 E6C bool;
    E7 E7C Option<order::Cloid>;
}
whole! {
    W0 W0C order::Order;
    W1 W1C order::Trigger;
    W2 W2C order::A;
    W3 W3C order::B2;
    W4 W4C order::C2;
}
keep! {
    K0 = <C<'static> as SerializeStruct>::serialize_field::<order::OrderTypeWire>;
    K1 = <P<'static> as SerializeStruct>::serialize_field::<order::OrderTypeWire>;
    K2 = <Wide<1> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K3 = <Wide<2> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K4 = <Wide<3> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K5 = <Wide<4> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K6 = <Wide<5> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K7 = <Wide<6> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K8 = <Wide<7> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K9 = <Wide<8> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K10 = <Wide<9> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K11 = <Wide<10> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K12 = <Wide<11> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K13 = <Wide<12> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K14 = <Wide<13> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K15 = <Wide<14> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K16 = <Wide<15> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K17 = <Wide<16> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K18 = <Wide<17> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K19 = <Wide<18> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K20 = <Wide<19> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K21 = <Wide<20> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K22 = <Wide<21> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K23 = <Wide<22> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K24 = <Wide<23> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K25 = <Wide<24> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K26 = <Wide<25> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K27 = <Wide<26> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K28 = <Wide<27> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K29 = <Wide<28> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K30 = <Wide<29> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K31 = <Wide<30> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K32 = <order::Tif as Serialize>::serialize::<&'static mut Pretty<'static>>;
}
fn main() {
    std::hint::black_box([&E0, &E0C, &E1, &E1C, &E2, &E2C, &E3, &E3C, &E4, &E4C, &E5, &E5C, &E6, &E6C, &E7, &E7C, &W0, &W0C, &W1, &W1C, &W2, &W2C, &W3, &W3C, &W4, &W4C, &K0, &K1, &K2, &K3, &K4, &K5, &K6, &K7, &K8, &K9, &K10, &K11, &K12, &K13, &K14, &K15, &K16, &K17, &K18, &K19, &K20, &K21, &K22, &K23, &K24, &K25, &K26, &K27, &K28, &K29, &K30, &K31, &K32]);
    filler::all(std::env::args().count());
}
