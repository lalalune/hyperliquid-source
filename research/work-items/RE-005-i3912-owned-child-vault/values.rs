pub struct OrderedValues<T>(pub BTreeSet<T>);
impl<T: Serialize> Serialize for OrderedValues<T> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s:S) -> Result<S::Ok,S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq=s.serialize_seq(Some(self.0.len()))?;
        for value in &self.0 {
            seq.serialize_element(value)?;
        }
        seq.end()
    }
}
