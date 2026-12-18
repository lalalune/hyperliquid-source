impl Serialize for SealedBlock {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = s.serialize_struct("SealedBlockWire", 2)?;
        out.serialize_field("header", &self.header)?;
        out.serialize_field("body", &self.body)?;
        out.end()
    }
}
