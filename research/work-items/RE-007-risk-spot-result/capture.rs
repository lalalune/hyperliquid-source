    std::hint::black_box(read_error as fn(_) -> _);
}

fn read_error(wire: &[u8]) -> Result<Capture, rmp_serde::decode::Error> {
    rmp_serde::from_slice(wire)
}
struct Capture;
impl<'de> serde::Deserialize<'de> for Capture {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Capture;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("seq") }
            #[inline(always)]
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<Capture, A::Error> {
                std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
                let _: Option<u64> = a.next_element()?;
                Ok(Capture)
            }
        }
        d.deserialize_seq(V)
    }
}
