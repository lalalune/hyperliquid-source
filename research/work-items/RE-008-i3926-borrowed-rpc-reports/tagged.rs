// Three-element extensions of the tagged tuple probe. See the Serde
// Serializer fallbacks in trait.rs for the ordinary tuple semantics.
impl<W: io::Write, F: Formatter> Serializer<W, F> {
    fn begin_tagged<'item, A: 'item, B, P: FnOnce(&'item A)>(
        &mut self,
        parts: &'item (&str, A, B),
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
        fn reply<A: ?Sized + Serialize, B: Serialize>(
            self,
            parts: &(&str, &A, B),
        ) -> Result<Self::Ok> {
            let mut selected = None;
            tri!(self.begin_tagged(parts, |value| selected = Some(*value)));
            // begin_tagged calls the selector once on every successful return.
            tri!(selected.unwrap().serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            tri!(parts.2.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            self.formatter
                .end_array(&mut self.writer)
                .map_err(Error::io)
        }

        #[inline(always)]
        fn note<A: Serialize>(self, parts: &(&str, A, String)) -> Result<Self::Ok> {
            tri!(self.begin_tagged(parts, |_| {}));
            tri!(parts.1.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            let message = parts.2.as_str();
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            tri!(message.serialize(&mut *self));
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
