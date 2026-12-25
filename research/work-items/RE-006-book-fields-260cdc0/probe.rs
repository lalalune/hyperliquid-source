fn main() {
    use book::*;
    use std::hint::black_box;
    type Output = serde_json::Result<Vec<u8>>;
    black_box(
        serde_json::to_vec_pretty::<BookOrder<PerpMarket>> as fn(&BookOrder<PerpMarket>) -> Output,
    );
    black_box(
        serde_json::to_vec_pretty::<BookOrder<SpotMarket>> as fn(&BookOrder<SpotMarket>) -> Output,
    );
    black_box(serde_json::to_vec_pretty::<OrderDescription> as fn(&OrderDescription) -> Output);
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
        <OrderDescription as serde::Serialize>::serialize::<&mut Pretty>
            as fn(&OrderDescription, &'static mut Pretty<'static>) -> serde_json::Result<()>,
    );
    fn tif_field(s: &mut Fields<'_>, v: Option<Tif>) -> serde_json::Result<()> {
        book::time_in_force(s, "tif", v)
    }
    black_box(tif_field as fn(&mut Fields<'_>, Option<Tif>) -> serde_json::Result<()>);
}
