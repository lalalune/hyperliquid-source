// A compact label and its following separator share one writer borrow.
// As in serde_json 1.0.154 (MIT OR Apache-2.0), propagate each formatter
// error and keep the escaping routine separate.
impl<W: io::Write, F: Formatter> Serializer<W, F> {
    fn begin_tagged<L: AsRef<str>>(&mut self, label: &L) -> Result<()> {
        let f = &mut self.formatter;
        let w = &mut self.writer;
        tri!(f.begin_array(w).map_err(Error::io));
        tri!(f.begin_array_value(w, true).map_err(Error::io));
        tri!(format_escaped_str(w, f, label.as_ref()).map_err(Error::io));
        tri!(f.end_array_value(w).map_err(Error::io));
        tri!(f.begin_array_value(w, false).map_err(Error::io));
        Ok(())
    }
}

macro_rules! tagged_method {
    () => {
        #[inline(always)]
        fn report_copy<L: Serialize + AsRef<str>, A: Serialize, B: Serialize + Copy>(
            self,
            parts: &(L, A, B),
        ) -> Result<Self::Ok> {
            tri!(self.begin_tagged(&parts.0));
            tri!(parts.1.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            let scalar = parts.2;
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            tri!(scalar.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            self.formatter
                .end_array(&mut self.writer)
                .map_err(Error::io)
        }

        #[inline(always)]
        fn report_measurement<L: Serialize + AsRef<str>, A: Serialize, B: Serialize>(
            self,
            parts: &(L, A, B),
        ) -> Result<Self::Ok> {
            tri!(self.begin_tagged(&parts.0));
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
            self.formatter
                .end_array(&mut self.writer)
                .map_err(Error::io)
        }

        #[inline(always)]
        fn report_flagged_measurement<
            L: Serialize + AsRef<str>,
            A: Serialize,
            B: Serialize + Copy,
            C: Serialize,
        >(
            self,
            parts: &(L, A, B, C),
        ) -> Result<Self::Ok> {
            tri!(self.begin_tagged(&parts.0));
            tri!(parts.1.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            let scalar = parts.2;
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            tri!(scalar.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            tri!(parts.3.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            self.formatter
                .end_array(&mut self.writer)
                .map_err(Error::io)
        }

        #[inline(always)]
        fn report_measurement_error<
            L: Serialize + AsRef<str>,
            A: Serialize,
            B: Serialize,
            C: Serialize + AsRef<str>,
        >(
            self,
            parts: &(L, A, B, C),
        ) -> Result<Self::Ok> {
            tri!(self.begin_tagged(&parts.0));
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
            let note = parts.3.as_ref();
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            tri!(note.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            self.formatter
                .end_array(&mut self.writer)
                .map_err(Error::io)
        }

        #[inline(always)]
        fn report_flagged_error<
            L: Serialize + AsRef<str>,
            A: Serialize,
            B: Serialize + Copy,
            C: Serialize,
            D: Serialize + AsRef<str>,
        >(
            self,
            parts: &(L, A, B, C, D),
        ) -> Result<Self::Ok> {
            tri!(self.begin_tagged(&parts.0));
            tri!(parts.1.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            let scalar = parts.2;
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            tri!(scalar.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            tri!(parts.3.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            let note = parts.4.as_ref();
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            tri!(note.serialize(&mut *self));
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
