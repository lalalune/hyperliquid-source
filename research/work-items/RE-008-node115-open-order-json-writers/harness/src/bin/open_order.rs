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
    K0 = <P<'static> as SerializeMap>::serialize_entry::<str, Option<std::num::NonZeroU64>>;
    K1 = <RoundVotes as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K2 = <RoundVotesN as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K3 = <P<'static> as SerializeMap>::serialize_entry::<str, Vec<W<4>>>;
    K4 = <P<'static> as SerializeSeq>::serialize_element::<Vec<W<4>>>;
    K5 = <TriggeredT as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K6 = <TrailTD as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K7 = <Or2U as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K8 = <Said as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K9 = <Builder as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K10 = <P<'static> as SerializeSeq>::serialize_element::<Builder>;
    K11 = <Condition as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K12 = <P<'static> as SerializeSeq>::serialize_element::<Condition>;
    K13 = <Distance as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K14 = <P<'static> as SerializeSeq>::serialize_element::<Distance>;
    K15 = <OpenOrder as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K16 = <P<'static> as SerializeSeq>::serialize_element::<OpenOrder>;
    K17 = <OpenA as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K18 = <OpenB as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K19 = <Taker as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K20 = <Builder as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K21 = <P<'static> as SerializeSeq>::serialize_element::<Taker>;
    K22 = <P<'static> as SerializeSeq>::serialize_element::<Builder>;
    K23 = <Client as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K24 = <Digest as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K25 = <Addr as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K26 = <OpenC as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K27 = <Amount as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K28 = <BookSide as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K29 = <P<'static> as SerializeMap>::serialize_entry::<str, Amount>;
    K30 = <P<'static> as SerializeMap>::serialize_entry::<str, String>;
    K31 = <P<'static> as SerializeSeq>::serialize_element::<String>;
    K32 = <N64 as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K33 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<W<24>>>;
    K34 = <P<'static> as SerializeSeq>::serialize_element::<W<8>>;
    K35 = <P<'static> as SerializeMap>::serialize_entry::<str, usize>;
    K36 = <P<'static> as SerializeSeq>::serialize_element::<usize>;
    K37 = <InnerTime as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K38 = <P<'static> as SerializeSeq>::serialize_element::<InnerTime>;
    K39 = <P<'static> as SerializeMap>::serialize_entry::<str, InnerTime>;
    K40 = <Wide<1> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K41 = <Wide<2> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K42 = <Wide<3> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K43 = <Wide<4> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K44 = <Wide<5> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K45 = <Wide<6> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K46 = <Wide<7> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K47 = <Wide<8> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K48 = <Wide<9> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K49 = <Wide<10> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K50 = <Wide<11> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K51 = <Wide<12> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K52 = <Wide<13> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K53 = <Wide<14> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K54 = <Wide<15> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K55 = <Wide<16> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K56 = <Wide<17> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K57 = <Wide<18> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K58 = <Wide<19> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K59 = <Wide<20> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K60 = <Wide<21> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K61 = <Wide<22> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K62 = <Wide<23> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K63 = <Wide<24> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K64 = <Wide<25> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K65 = <Wide<26> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K66 = <Wide<27> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K67 = <Wide<28> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K68 = <Wide<29> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K69 = <Wide<30> as Serialize>::serialize::<&'static mut Pretty<'static>>;
}
fn main() {
    std::hint::black_box([&E0, &E0C, &S0, &S0C, &W0, &W0C, &W1, &W1C, &K0, &K1, &K2, &K3, &K4, &K5, &K6, &K7, &K8, &K9, &K10, &K11, &K12, &K13, &K14, &K15, &K16, &K17, &K18, &K19, &K20, &K21, &K22, &K23, &K24, &K25, &K26, &K27, &K28, &K29, &K30, &K31, &K32, &K33, &K34, &K35, &K36, &K37, &K38, &K39, &K40, &K41, &K42, &K43, &K44, &K45, &K46, &K47, &K48, &K49, &K50, &K51, &K52, &K53, &K54, &K55, &K56, &K57, &K58, &K59, &K60, &K61, &K62, &K63, &K64, &K65, &K66, &K67, &K68, &K69]);
    filler::all(std::env::args().count());
}
