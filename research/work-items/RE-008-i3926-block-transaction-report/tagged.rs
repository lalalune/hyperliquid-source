impl<W: io::Write, F: Formatter> Serializer<W, F> {
    fn group_start<'b, T>(
        &mut self,
        parts: &(&str, &'b Vec<T>),
    ) -> Result<core::slice::Iter<'b, T>> {
        let w = &mut self.writer;
        let f = &mut self.formatter;
        tri!(f.begin_array(w).map_err(Error::io));
        tri!(f.begin_array_value(w, true).map_err(Error::io));
        tri!(format_escaped_str(w, f, parts.0).map_err(Error::io));
        tri!(f.end_array_value(w).map_err(Error::io));
        let items = parts.1;
        tri!(f.begin_array_value(w, false).map_err(Error::io));
        let blocks = items.iter();
        tri!(f.begin_array(w).map_err(Error::io));
        Ok(blocks)
    }
    #[inline(always)]
    fn full_group<'entry, K: Serialize>(
        &mut self,
        group: &(&'entry K, Vec<&'entry K>),
    ) -> Result<()> {
        tri!(self
            .formatter
            .begin_array(&mut self.writer)
            .map_err(Error::io));
        tri!(self
            .formatter
            .begin_array_value(&mut self.writer, true)
            .map_err(Error::io));
        tri!(group.0.serialize(&mut *self));
        tri!(self
            .formatter
            .end_array_value(&mut self.writer)
            .map_err(Error::io));
        use serde::ser::SerializeSeq;
        let txs = group.1.iter();
        tri!(self
            .formatter
            .begin_array_value(&mut self.writer, false)
            .map_err(Error::io));
        let mut seq = tri!(serde::Serializer::serialize_seq(
            &mut *self,
            Some(txs.len())
        ));
        for tx in txs {
            tri!(seq.serialize_element(tx));
        }
        tri!(seq.end());
        tri!(self
            .formatter
            .end_array_value(&mut self.writer)
            .map_err(Error::io));
        self.formatter
            .end_array(&mut self.writer)
            .map_err(Error::io)
    }
}
macro_rules! tagged_method {
    () => {
        #[inline(always)]
        fn received_groups<'entry, K: Serialize>(
            self,
            fields: &(&str, &Vec<(&'entry K, Vec<&'entry K>)>),
        ) -> Result<Self::Ok> {
            let iter = tri!(self.group_start(fields));
            let mut first = true;
            for pair in iter {
                tri!(self
                    .formatter
                    .begin_array_value(&mut self.writer, first)
                    .map_err(Error::io));
                first = false;
                tri!(self.full_group(pair));
                tri!(self
                    .formatter
                    .end_array_value(&mut self.writer)
                    .map_err(Error::io));
            }
            tri!(self
                .formatter
                .end_array(&mut self.writer)
                .map_err(Error::io));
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
