//! Roots of one group of writers; see `roots.rs`.
#[path = "../roots.rs"]
mod roots;
use roots::*;
#[path = "../filler.rs"]
mod filler;
keep! {
    K0 = <P<'static> as SerializeSeq>::serialize_element::<&'static f64>;
    K1 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<(Time, OraclePxs)>>;
    K2 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<(Time, W<8>)>>;
    K3 = <OraclePxs as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K4 = <InnerTime as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K5 = <P<'static> as SerializeSeq>::serialize_element::<InnerTime>;
    K6 = <P<'static> as SerializeMap>::serialize_entry::<str, InnerTime>;
    K7 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<W<24>>>;
    K8 = <P<'static> as SerializeMap>::serialize_entry::<str, QIter<W<4>>>;
    K9 = <P<'static> as SerializeMap>::serialize_entry::<str, W<8>>;
    K10 = <P<'static> as SerializeMap>::serialize_entry::<str, OraclePxs>;
    K11 = <P<'static> as SerializeMap>::serialize_entry::<str, BTreeSet<N64>>;
    K12 = <P<'static> as SerializeMap>::serialize_entry::<str, u64>;
    K13 = <P<'static> as SerializeSeq>::serialize_element::<u64>;
    K14 = <P<'static> as SerializeMap>::serialize_entry::<str, f64>;
    K15 = <P<'static> as SerializeSeq>::serialize_element::<f64>;
    K16 = <M64 as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K17 = <P<'static> as SerializeMap>::serialize_entry::<str, M64>;
    K18 = <P<'static> as SerializeMap>::serialize_entry::<str, BTreeMap<u64, u64>>;
    K19 = <P<'static> as SerializeMap>::serialize_entry::<str, BTreeSet<K64>>;
}
fn main() {
    std::hint::black_box([&K0, &K1, &K2, &K3, &K4, &K5, &K6, &K7, &K8, &K9, &K10, &K11, &K12, &K13, &K14, &K15, &K16, &K17, &K18, &K19]);
    filler::all(std::env::args().count());
}
