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
    W0 W0C Tagged;
    W1 W1C Tuples;
}
keep! {
    K0 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<(Time, OraclePxs)>>;
    K1 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<(Time, W<8>)>>;
    K2 = <OraclePxs as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K3 = <InnerTime as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K4 = <P<'static> as SerializeSeq>::serialize_element::<InnerTime>;
    K5 = <P<'static> as SerializeMap>::serialize_entry::<str, InnerTime>;
    K6 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<W<24>>>;
    K7 = <P<'static> as SerializeMap>::serialize_entry::<str, QIter<W<4>>>;
    K8 = <P<'static> as SerializeMap>::serialize_entry::<str, W<8>>;
    K9 = <P<'static> as SerializeMap>::serialize_entry::<str, OraclePxs>;
    K10 = <P<'static> as SerializeMap>::serialize_entry::<str, BTreeSet<N64>>;
    K11 = <P<'static> as SerializeMap>::serialize_entry::<str, Vec<u64>>;
    K12 = <P<'static> as SerializeMap>::serialize_entry::<str, Option<u64>>;
    K13 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<u64>>;
    K14 = <P<'static> as SerializeSeq>::serialize_element::<ReferenceOracleKeyS>;
    K15 = <SpecialRefOracleKeyS as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K16 = <OracleKindS as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K17 = <Broadcast as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K18 = <Digest as Serialize>::serialize::<&'static mut Pretty<'static>>;
}
fn main() {
    std::hint::black_box([&E0, &E0C, &S0, &S0C, &W0, &W0C, &W1, &W1C, &K0, &K1, &K2, &K3, &K4, &K5, &K6, &K7, &K8, &K9, &K10, &K11, &K12, &K13, &K14, &K15, &K16, &K17, &K18]);
    filler::all(std::env::args().count());
}
