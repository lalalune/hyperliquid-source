//! Text, tag and link maps.
#![allow(dead_code, unused_macros)]
#[macro_use]
mod roots;
use roots::*;

keep! {
    R0 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<(Time, OraclePxs)>>;
    R1 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<(Time, W<8>)>>;
    R2 = <OraclePxs as Serialize>::serialize::<&'static mut Pretty<'static>>;
    R3 = <InnerTime as Serialize>::serialize::<&'static mut Pretty<'static>>;
    R4 = <P<'static> as SerializeSeq>::serialize_element::<InnerTime>;
    R5 = <P<'static> as SerializeMap>::serialize_entry::<str, InnerTime>;
    R6 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<W<24>>>;
    R7 = <P<'static> as SerializeMap>::serialize_entry::<str, Queue<W<4>>>;
    R8 = <P<'static> as SerializeMap>::serialize_entry::<str, W<8>>;
    R9 = <P<'static> as SerializeMap>::serialize_entry::<str, OraclePxs>;
    R10 = <L1Map<Addr, StakingLink> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    R11 = <Digest as Serialize>::serialize::<&'static mut Pretty<'static>>;
    R12 = <Addr as Serialize>::serialize::<&'static mut Pretty<'static>>;
    R13 = <M64 as Serialize>::serialize::<&'static mut Pretty<'static>>;
    R14 = <M64 as Serialize>::serialize::<&'static mut Compact<'static>>;
    R15 = <N64 as Serialize>::serialize::<&'static mut Pretty<'static>>;
    R16 = <N64 as Serialize>::serialize::<&'static mut Compact<'static>>;
    R17 = <P<'static> as SerializeMap>::serialize_entry::<str, u64>;
    R18 = <C<'static> as SerializeMap>::serialize_entry::<str, u64>;
    R19 = <P<'static> as SerializeSeq>::serialize_element::<u64>;
    R20 = <C<'static> as SerializeSeq>::serialize_element::<u64>;
    R21 = <Tagged as Serialize>::serialize::<&'static mut Pretty<'static>>;
    R22 = <P<'static> as SerializeStructVariant>::end;
    R23 = <P<'static> as SerializeMap>::serialize_entry::<str, StakingLinks>;
    R24 = <P<'static> as SerializeMap>::serialize_entry::<str, L1Map<Name, TemplateType>>;
    R25 = <L1Map<Name, TemplateType> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    R26 = <P<'static> as SerializeMap>::serialize_entry::<str, L1Map<InnerTime, TemplateType>>;
    R27 = <L1Map<InnerTime, TemplateType> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    R28 = <P<'static> as SerializeMap>::serialize_entry::<str, L1Map<N64, Vec<f64>>>;
    R29 = <L1Map<N64, Vec<f64>> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    R32 = <P<'static> as SerializeMap>::serialize_entry::<str, f64>;
    R33 = <P<'static> as SerializeSeq>::serialize_element::<f64>;
    R35 = <P<'static> as SerializeMap>::serialize_entry::<str, M64>;
    R36 = <P<'static> as SerializeSeq>::serialize_element::<&'static f64>;
    R37 = <P<'static> as SerializeMap>::serialize_entry::<str, L1Map<String, Option<Name>>>;
    R38 = <L1Map<String, Option<Name>> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    R39 = <P<'static> as SerializeMap>::serialize_entry::<str, L1Map<String, N64>>;
    R40 = <L1Map<String, N64> as Serialize>::serialize::<&'static mut Pretty<'static>>;
}
keep! {
    T0 = <P<'static> as SerializeMap>::serialize_entry::<str, templates::Templates>;
    T1 = <P<'static> as SerializeMap>::serialize_entry::<str, String>;
    T2 = <Inner<String, templates::KeywordHint> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    #[cfg(c1)] C1 = <P<'static> as SerializeSeq>::serialize_element::<sides::UnvalidatedString>;
    #[cfg(d0)] D0 = <sides::NameAndDescription as Serialize>::serialize::<&'static mut Pretty<'static>>;
    #[cfg(d1)] D1 = <P<'static> as serde::ser::SerializeTupleStruct>::serialize_field::<sides::UnvalidatedString>;
    #[cfg(p0)] A8 = <sides::Pair as Serialize>::serialize::<&'static mut Pretty<'static>>;
}
wide! {
    Q1 1; Q2 2; Q3 3; Q4 4; Q5 5; Q6 6; Q7 7; Q8 8; Q9 9; Q10 10;
    Q11 11; Q12 12; Q13 13; Q14 14; Q15 15; Q16 16; Q17 17; Q18 18; Q19 19; Q20 20;
    Q21 21; Q22 22; Q23 23; Q24 24; Q25 25; Q26 26; Q27 27; Q28 28; Q29 29; Q30 30;
}
fn main() {
    std::hint::black_box([
        &R0, &R1, &R2, &R3, &R4, &R5, &R6, &R7, &R8, &R9, &R10, &R11, &R12, &R13, &R14, &R15,
        &R16, &R17, &R18, &R19, &R20, &R21, &R22, &R23, &R24, &R25, &R26, &R27, &R28, &R29,
        &R32, &R33, &R35, &R36, &R37, &R38, &R39, &R40, &Q1, &Q2, &Q3, &Q4, &Q5, &Q6, &Q7,
        &Q8, &Q9, &Q10, &Q11, &Q12, &Q13, &Q14, &Q15, &Q16, &Q17, &Q18, &Q19, &Q20, &Q21, &Q22, &Q23,
        &Q24, &Q25, &Q26, &Q27, &Q28, &Q29, &Q30,
    ]);
    filler::all(std::env::args().count());
    sides::heavy(std::env::args().count());
    more::all(std::env::args().count());
}
