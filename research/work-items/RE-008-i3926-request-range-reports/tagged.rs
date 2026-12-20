#[inline]
fn count<W: io::Write>(writer: &mut W, value: u64) -> io::Result<()> {
    let mut buffer = itoa::Buffer::new();
    let text = buffer.format(value);
    writer.write_all(text.as_bytes())
}
// Formatter calls follow the compact tuple protocol in serde_json 1.0.154.
impl<W: io::Write, F: Formatter> Serializer<W, F> {
    fn request_start<'a, Q>(&mut self, label: &&str, query: &&'a Q) -> Result<&'a Q> {
        let f = &mut self.formatter;
        let w = &mut self.writer;
        tri!(f.begin_array(w).map_err(Error::io));
        tri!(f.begin_array_value(w, true).map_err(Error::io));
        tri!(format_escaped_str(w, f, *label).map_err(Error::io));
        tri!(f.end_array_value(w).map_err(Error::io));
        let data = *query;
        tri!(f.begin_array_value(w, false).map_err(Error::io));
        Ok(data)
    }
    fn prune_series<T: Serialize>(&mut self, parts: &(&str, u64, u64, &Vec<T>)) -> Result<()> {
        let f = &mut self.formatter;
        let w = &mut self.writer;
        tri!(f.begin_array(w).map_err(Error::io));
        tri!(f.begin_array_value(w, true).map_err(Error::io));
        tri!(format_escaped_str(w, f, parts.0).map_err(Error::io));
        tri!(f.end_array_value(w).map_err(Error::io));
        let original = parts.1;
        tri!(f.begin_array_value(w, false).map_err(Error::io));
        tri!(count(w, original).map_err(Error::io));
        tri!(f.end_array_value(w).map_err(Error::io));
        let remaining = parts.2;
        tri!(f.begin_array_value(w, false).map_err(Error::io));
        tri!(count(w, remaining).map_err(Error::io));
        tri!(f.end_array_value(w).map_err(Error::io));
        let ranges = parts.3;
        tri!(f.begin_array_value(w, false).map_err(Error::io));
        let iter = ranges.iter();
        tri!(f.begin_array(w).map_err(Error::io));
        let mut first = true;
        for range in iter {
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, first)
                .map_err(Error::io));
            first = false;
            tri!(range.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
        }
        tri!(self
            .formatter
            .end_array(&mut self.writer)
            .map_err(Error::io));
        Ok(())
    }
}
macro_rules! tagged_method {
    () => {
        #[inline(always)]
        fn request_fields<Q: Serialize, S: Serialize>(
            self,
            fields: &(&str, &Q, &S),
        ) -> Result<Self::Ok> {
            let query = tri!(self.request_start(&fields.0, &fields.1));
            tri!(query.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            let reasons = fields.2;
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            tri!(reasons.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            self.formatter
                .end_array(&mut self.writer)
                .map_err(Error::io)
        }
        #[inline(always)]
        fn pruned_fields<T: Serialize>(
            self,
            fields: &(&str, u64, u64, &Vec<T>),
        ) -> Result<Self::Ok> {
            tri!(self.prune_series(fields));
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
