// A two-element version of RE-008-i3926-query-writers/tagged.rs.
// The borrowed path takes the reference after the label has succeeded.
// The inline path projects its value only when writing the second element.
impl<W: io::Write, F: Formatter> Serializer<W, F> {
    fn begin_tagged<'item, E: 'item, P: FnOnce(&'item E)>(
        &mut self,
        parts: &'item (&str, E),
        select: P,
    ) -> Result<()> {
        let f = &mut self.formatter;
        let w = &mut self.writer;
        tri!(f.begin_array(w).map_err(Error::io));
        tri!(f.begin_array_value(w, true).map_err(Error::io));
        tri!(format_escaped_str(w, f, parts.0).map_err(Error::io));
        tri!(f.end_array_value(w).map_err(Error::io));
        select(&parts.1);
        tri!(f.begin_array_value(w, false).map_err(Error::io));
        Ok(())
    }
}

macro_rules! tagged_method {
    () => {
        #[inline(always)]
        fn report_borrowed<T: ?Sized + Serialize>(self, parts: &(&str, &T)) -> Result<Self::Ok> {
            let mut selected = None;
            tri!(self.begin_tagged(parts, |value| selected = Some(*value)));
            // Successful return above implies the selector ran exactly once.
            tri!(selected.unwrap().serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            self.formatter
                .end_array(&mut self.writer)
                .map_err(Error::io)
        }

        #[inline(always)]
        fn report_inline<T: Serialize>(self, parts: &(&str, T)) -> Result<Self::Ok> {
            tri!(self.begin_tagged(parts, |_| {}));
            tri!(parts.1.serialize(&mut *self));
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
