// A compact label and its following separator share one writer borrow.
// As in serde_json 1.0.154 (MIT OR Apache-2.0), propagate each formatter
// error and keep the escaping routine separate.
impl<W: io::Write, F: Formatter> Serializer<W, F> {
    fn begin_tagged(&mut self, label: &&str) -> Result<()> {
        let f = &mut self.formatter;
        let w = &mut self.writer;
        tri!(f.begin_array(w).map_err(Error::io));
        tri!(f.begin_array_value(w, true).map_err(Error::io));
        tri!(format_escaped_str(w, f, *label).map_err(Error::io));
        tri!(f.end_array_value(w).map_err(Error::io));
        tri!(f.begin_array_value(w, false).map_err(Error::io));
        Ok(())
    }
}

macro_rules! tagged_method {
    () => {
        #[inline(always)]
        fn serialize_tagged<K: Serialize, V: Serialize>(
            self,
            fields: &(&str, K, V),
        ) -> Result<Self::Ok> {
            tri!(self.begin_tagged(&fields.0));
            tri!(fields.1.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            tri!(fields.2.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            self.formatter
                .end_array(&mut self.writer)
                .map_err(Error::io)
        }
    };
}
