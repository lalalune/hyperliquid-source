// A compact label and its following separator share one writer borrow.
// As in serde_json 1.0.154 (MIT OR Apache-2.0), propagate each formatter
// error and keep the escaping routine separate.
impl<W: io::Write, F: Formatter> Serializer<W, F> {
    #[inline(always)]
    fn pair_body<A: Serialize, B: Serialize>(&mut self, values: &(A, B)) -> Result<()> {
        tri!(self
            .formatter
            .begin_array_value(&mut self.writer, true)
            .map_err(Error::io));
        tri!(values.0.serialize(&mut *self));
        tri!(self
            .formatter
            .end_array_value(&mut self.writer)
            .map_err(Error::io));
        tri!(self
            .formatter
            .begin_array_value(&mut self.writer, false)
            .map_err(Error::io));
        tri!(values.1.serialize(&mut *self));
        tri!(self
            .formatter
            .end_array_value(&mut self.writer)
            .map_err(Error::io));
        Ok(())
    }
    #[inline(always)]
    fn write_pairs<A: Serialize, B: Serialize>(
        &mut self,
        iter: core::slice::Iter<'_, (A, B)>,
    ) -> Result<()> {
        let w = &mut self.writer;
        let f = &mut self.formatter;
        tri!(f.begin_array(w).map_err(Error::io));
        if iter.len() != 0 {
            tri!(f.begin_array_value(w, true).map_err(Error::io));
            tri!(f.begin_array(w).map_err(Error::io));
        }
        let mut first = true;
        for item in iter {
            if !first {
                tri!(self
                    .formatter
                    .begin_array_value(&mut self.writer, false)
                    .map_err(Error::io));
                tri!(self
                    .formatter
                    .begin_array(&mut self.writer)
                    .map_err(Error::io));
            }
            first = false;
            tri!(self.pair_body(item));
            tri!(self
                .formatter
                .end_array(&mut self.writer)
                .map_err(Error::io));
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
    fn tag_borrowed_series<A: Serialize, B: Serialize>(
        &mut self,
        parts: &(&str, &Vec<(A, B)>),
    ) -> Result<()> {
        let f = &mut self.formatter;
        let w = &mut self.writer;
        tri!(f.begin_array(w).map_err(Error::io));
        tri!(f.begin_array_value(w, true).map_err(Error::io));
        tri!(format_escaped_str(w, f, parts.0).map_err(Error::io));
        tri!(f.end_array_value(w).map_err(Error::io));
        let values = parts.1;
        tri!(f.begin_array_value(w, false).map_err(Error::io));
        let iter = values.iter();
        self.write_pairs(iter)
    }
    fn tag_owned_series<A: Serialize, B: Serialize>(
        &mut self,
        parts: &(&str, Vec<(A, B)>),
    ) -> Result<()> {
        let f = &mut self.formatter;
        let w = &mut self.writer;
        tri!(f.begin_array(w).map_err(Error::io));
        tri!(f.begin_array_value(w, true).map_err(Error::io));
        tri!(format_escaped_str(w, f, parts.0).map_err(Error::io));
        tri!(f.end_array_value(w).map_err(Error::io));
        let iter = parts.1.iter();
        tri!(f.begin_array_value(w, false).map_err(Error::io));
        self.write_pairs(iter)
    }
}
macro_rules! tagged_method {
    () => {
        #[inline(always)]
        fn borrowed_series<A: Serialize, B: Serialize>(
            self,
            parts: &(&str, &Vec<(A, B)>),
        ) -> Result<Self::Ok> {
            tri!(self.tag_borrowed_series(parts));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            self.formatter
                .end_array(&mut self.writer)
                .map_err(Error::io)
        }

        #[inline(always)]
        fn owned_series<A: Serialize, B: Serialize>(
            self,
            parts: &(&str, Vec<(A, B)>),
        ) -> Result<Self::Ok> {
            tri!(self.tag_owned_series(parts));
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
