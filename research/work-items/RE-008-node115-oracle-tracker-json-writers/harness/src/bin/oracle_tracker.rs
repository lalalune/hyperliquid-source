//! Roots of one group of writers; see `roots.rs`.
#[path = "../roots.rs"]
mod roots;
use roots::*;
#[path = "../filler.rs"]
mod filler;
keep! {
    K0 = <P<'static> as SerializeMap>::serialize_entry::<str, OracleTracker>;
    K1 = <L1Map<ReferenceOracleKeyN, Track<7>> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K2 = <L1Map<ReferenceOracleKeyN, Track<2>> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K3 = <L1Map<ReferenceOracleKeyN, Track<4>> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K4 = <KeyTracker as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K5 = <P<'static> as SerializeSeq>::serialize_element::<L1Map<ReferenceOracleKeyN, Track<7>>>;
    K6 = <P<'static> as SerializeSeq>::serialize_element::<L1Map<ReferenceOracleKeyN, Track<2>>>;
    K7 = <P<'static> as SerializeSeq>::serialize_element::<L1Map<ReferenceOracleKeyN, Track<4>>>;
    K8 = <P<'static> as SerializeSeq>::serialize_element::<KeyTracker>;
    K9 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<(Time, OraclePxs)>>;
    K10 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<(Time, W<8>)>>;
    K11 = <OraclePxs as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K12 = <InnerTime as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K13 = <P<'static> as SerializeSeq>::serialize_element::<InnerTime>;
    K14 = <P<'static> as SerializeMap>::serialize_entry::<str, InnerTime>;
    K15 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<W<24>>>;
    K16 = <P<'static> as SerializeMap>::serialize_entry::<str, QIter<W<4>>>;
    K17 = <P<'static> as SerializeMap>::serialize_entry::<str, W<8>>;
    K18 = <P<'static> as SerializeMap>::serialize_entry::<str, OraclePxs>;
    K19 = <SpecialRefOracleKey as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K20 = <OracleKind as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K21 = <ReferenceOracleKeyN as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K22 = <P<'static> as SerializeMap>::serialize_entry::<str, BTreeMap<u64, u64>>;
    K23 = <P<'static> as SerializeMap>::serialize_entry::<str, u64>;
    K24 = <P<'static> as SerializeSeq>::serialize_element::<u64>;
    K25 = <P<'static> as SerializeMap>::serialize_entry::<str, BTreeSet<M64>>;
}
fn main() {
    std::hint::black_box([&K0, &K1, &K2, &K3, &K4, &K5, &K6, &K7, &K8, &K9, &K10, &K11, &K12, &K13, &K14, &K15, &K16, &K17, &K18, &K19, &K20, &K21, &K22, &K23, &K24, &K25]);
    filler::all(std::env::args().count());
}
