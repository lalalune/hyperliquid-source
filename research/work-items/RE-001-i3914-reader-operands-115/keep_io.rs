struct KeepIo;
impl<'de> Visitor<'de> for KeepIo {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str("a map") }
    #[inline(always)]
    fn visit_map<A: MapAccess<'de>>(self, _: A) -> Result<(), A::Error> {
        std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
        Ok(())
    }
}
