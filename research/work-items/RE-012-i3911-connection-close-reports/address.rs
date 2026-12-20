// The head uses one writer borrow up to and including the separator.
// Use the existing serde_json formatter for both compact and pretty JSON.
macro_rules! start_report {
    ($ser:ident,$parts:ident) => {{
        let f = &mut $ser.formatter;
        let w = &mut $ser.writer;
        tri!(f.begin_array(w).map_err(Error::io));
        tri!(f.begin_array_value(w, true).map_err(Error::io));
        tri!(format_escaped_str(w, f, $parts.0).map_err(Error::io));
        tri!(f.end_array_value(w).map_err(Error::io));
        tri!(f.begin_array_value(w, false).map_err(Error::io));
    }};
}

macro_rules! tagged_method {
    () => {
        #[inline]
        fn address_bare<A: Serialize>(self, parts: &(&str, A)) -> Result<Self::Ok> {
            start_report!(self, parts);

            tri!(parts.1.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            self.formatter
                .end_array(&mut self.writer)
                .map_err(Error::io)
        }
        #[inline]
        fn address_message<A: Serialize, B: Serialize + AsRef<str>>(
            self,
            parts: &(&str, A, B),
        ) -> Result<Self::Ok> {
            start_report!(self, parts);

            tri!(parts.1.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            let text = parts.2.as_ref();
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            tri!(text.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            self.formatter
                .end_array(&mut self.writer)
                .map_err(Error::io)
        }
        #[inline]
        fn address_disconnect<
            A: Serialize,
            B: Serialize + AsRef<str>,
            C: Serialize + Copy,
            D: Serialize,
        >(
            self,
            parts: &(&str, A, B, C, D),
        ) -> Result<Self::Ok> {
            start_report!(self, parts);

            tri!(parts.1.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            let text = parts.2.as_ref();
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            tri!(text.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            let word = parts.3;
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            tri!(word.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            tri!(parts.4.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            self.formatter
                .end_array(&mut self.writer)
                .map_err(Error::io)
        }
        #[inline]
        fn address_request<A: Serialize, B: Serialize, C: Serialize + AsRef<str>>(
            self,
            parts: &(&str, A, B, C),
        ) -> Result<Self::Ok> {
            start_report!(self, parts);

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
            let text = parts.3.as_ref();
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            tri!(text.serialize(&mut *self));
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
