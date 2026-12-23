fn main() {
    use book::*;
    use std::hint::black_box;
    black_box(Vec::<u32>::reserve as fn(&mut Vec<u32>, usize));
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
    type Pretty<'a> =
        serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>;
    type Fields<'a> = <&'a mut Pretty<'a> as serde::Serializer>::SerializeStruct;
    black_box(
        <Fields<'_> as serde::ser::SerializeMap>::serialize_key::<str>
            as fn(&mut Fields<'static>, &str) -> serde_json::Result<()>,
    );
    black_box(
        BookOrder::<SpotMarket>::pretty
            as fn(&BookOrder<SpotMarket>, &'static mut Pretty<'static>) -> serde_json::Result<()>,
    );
    black_box(
        BookOrder::<PerpMarket>::pretty
            as fn(&BookOrder<PerpMarket>, &'static mut Pretty<'static>) -> serde_json::Result<()>,
    );
    black_box(
        order_id::<Fields<'static>>
            as fn(&mut Fields<'static>, &'static str, Oid) -> serde_json::Result<()>,
    );
    black_box(
        time_in_force::<Fields<'static>>
            as fn(&mut Fields<'static>, &'static str, Option<Tif>) -> serde_json::Result<()>,
    );
    black_box(
        hex::serialize_raw::<&mut Pretty>
            as fn(&mut [u8], &[u8], &'static mut Pretty<'static>) -> serde_json::Result<()>,
    );
    black_box(
        serde_json::ser::nested::<Fields<'static>, OrderCore<SpotMarket>>
            as fn(&mut Fields<'static>, &str, &OrderCore<SpotMarket>) -> serde_json::Result<()>,
    );
    black_box(
        serde_json::ser::nested::<Fields<'static>, OrderCore<PerpMarket>>
            as fn(&mut Fields<'static>, &str, &OrderCore<PerpMarket>) -> serde_json::Result<()>,
    );
}
