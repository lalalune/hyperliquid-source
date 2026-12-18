pub struct Envelope { moh: DexMetadata }
#[inline(never)]
fn put_moh<S: SerializeStruct>(st: &mut S, v: &DexMetadata) -> Result<(), S::Error> {
    st.serialize_field("moh", v)
}
impl Serialize for Envelope {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("House", 1)?;
        put_moh(&mut st, &self.moh)?;
        st.end()
    }
}
