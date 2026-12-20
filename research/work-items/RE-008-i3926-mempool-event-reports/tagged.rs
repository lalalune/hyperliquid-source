// A compact label and its following separator share one writer borrow.
// As in serde_json 1.0.154 (MIT OR Apache-2.0), propagate each formatter
// error and keep the escaping routine separate.
impl<W: io::Write, F: Formatter> Serializer<W, F> {
    fn begin_tagged<T, U>(
        &mut self,
        label: &&str,
        select: impl FnOnce() -> T,
        begin: impl FnOnce(&mut W, &mut F, T) -> io::Result<U>,
    ) -> Result<U> {
        let f = &mut self.formatter;
        let w = &mut self.writer;
        tri!(f.begin_array(w).map_err(Error::io));
        tri!(f.begin_array_value(w, true).map_err(Error::io));
        tri!(format_escaped_str(w, f, *label).map_err(Error::io));
        tri!(f.end_array_value(w).map_err(Error::io));
        let next = select();
        tri!(f.begin_array_value(w, false).map_err(Error::io));
        begin(w, f, next).map_err(Error::io)
    }
}

macro_rules! tagged_method {
    () => {
        #[inline(always)]
        fn list_fields<T: Serialize>(self, parts: &(&str, &Vec<&T>)) -> Result<Self::Ok> {
            let iter = tri!(self.begin_tagged(
                &parts.0,
                || parts.1,
                |w, f, list| {
                    let iter = list.iter();
                    f.begin_array(w)?;
                    Ok(iter)
                }
            ));
            let mut first = true;
            for &item in iter {
                tri!(self
                    .formatter
                    .begin_array_value(&mut self.writer, first)
                    .map_err(Error::io));
                first = false;
                tri!(item.serialize(&mut *self));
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

        #[inline(always)]
        fn tx_fields<A: Serialize, B: Serialize>(
            self,
            parts: &(&str, A, B, &str),
        ) -> Result<Self::Ok> {
            tri!(self.begin_tagged(&parts.0, || (), |_, _, ()| Ok(())));
            tri!(parts.1.serialize(&mut *self));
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
            let last = parts.3;
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            tri!(last.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            self.formatter
                .end_array(&mut self.writer)
                .map_err(Error::io)
        }
        #[inline(always)]
        fn evict_fields<A: Serialize>(self, parts: &(&str, A, String)) -> Result<Self::Ok> {
            tri!(self.begin_tagged(&parts.0, || (), |_, _, ()| Ok(())));
            tri!(parts.1.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            let last = parts.2.as_str();
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            tri!(last.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            self.formatter
                .end_array(&mut self.writer)
                .map_err(Error::io)
        }
        #[inline(always)]
        fn block_fields<A: Serialize, B: Serialize>(
            self,
            parts: &(&str, A, &B),
        ) -> Result<Self::Ok> {
            tri!(self.begin_tagged(&parts.0, || (), |_, _, ()| Ok(())));
            tri!(parts.1.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            let last = parts.2;
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            tri!(last.serialize(&mut *self));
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
