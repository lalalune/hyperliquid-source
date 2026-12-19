
struct PriceSeries;
impl<'de> serde::de::Visitor<'de> for PriceSeries {
    type Value = ();
    fn expecting(&self, f:&mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("price series")
    }
    fn visit_seq<A:serde::de::SeqAccess<'de>>(self, mut seq:A) -> Result<(),A::Error> {
        std::hint::black_box(A::next_element::<qty::Px> as *const ());
        std::hint::black_box(A::next_element::<other::OtherPx> as *const ());
        while let Some(p)=seq.next_element::<qty::Px>()? {
            std::hint::black_box(p);
        }
        Ok(())
    }
}
#[no_mangle]
pub fn read_series(input:&str) -> Result<(),serde_json::Error> {
    serde::Deserializer::deserialize_seq(&mut serde_json::Deserializer::from_str(input),PriceSeries)
}
