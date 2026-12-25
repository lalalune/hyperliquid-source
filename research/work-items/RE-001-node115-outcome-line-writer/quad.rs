        #[inline(always)]
        fn quad<K: Serialize, A: Serialize, B: Serialize>(self, parts: &(&str, K, A, B)) -> Result<Self::Ok> {
            tri!(self.begin4(&parts.0));
            tri!(parts.1.serialize(&mut *self));
            tri!(self.formatter.end_array_value(&mut self.writer).map_err(Error::io));
            tri!(self.formatter.begin_array_value(&mut self.writer, false).map_err(Error::io));
            tri!(parts.2.serialize(&mut *self));
            tri!(self.formatter.end_array_value(&mut self.writer).map_err(Error::io));
            tri!(self.formatter.begin_array_value(&mut self.writer, false).map_err(Error::io));
            tri!(parts.3.serialize(&mut *self));
            tri!(self.formatter.end_array_value(&mut self.writer).map_err(Error::io));
            self.formatter.end_array(&mut self.writer).map_err(Error::io)
        }
