// Compact count and arrival projection. Adapted from the MIT
// RE-008-i3926-mempool-size-record probe and serde_json 1.0.154.
impl<W: io::Write, F: Formatter> Serializer<W, F> {
    fn stat_start<'v, 'p, K, T>(
        &mut self,
        row: &'v (&str, [(&str, u64); 6], Vec<(&'p K, &'p T)>),
    ) -> Result<(
        Option<(&'p K, &'p T)>,
        core::slice::Iter<'v, (&'p K, &'p T)>,
    )> {
        let w = &mut self.writer;
        let f = &mut self.formatter;
        tri!(f.begin_array(w).map_err(Error::io));
        tri!(f.begin_array_value(w, true).map_err(Error::io));
        tri!(format_escaped_str(w, f, row.0).map_err(Error::io));
        tri!(f.end_array_value(w).map_err(Error::io));
        tri!(f.begin_array_value(w, false).map_err(Error::io));
        tri!(f.begin_array(w).map_err(Error::io));
        for i in 0..6 {
            tri!(f.begin_array_value(w, i == 0).map_err(Error::io));
            tri!(f.begin_array(w).map_err(Error::io));
            tri!(f.begin_array_value(w, true).map_err(Error::io));
            tri!(format_escaped_str(w, f, row.1[i].0).map_err(Error::io));
            tri!(f.end_array_value(w).map_err(Error::io));
            let word = row.1[i].1;
            tri!(f.begin_array_value(w, false).map_err(Error::io));
            tri!(w
                .write_all(itoa::Buffer::new().format(word).as_bytes())
                .map_err(Error::io));
            // Experimentally preserve the boundary between the decimal
            // append and the following length read. This is a compiler
            // constraint on the probe, with no machine fence on x86-64.
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::AcqRel);
            tri!(f.end_array_value(w).map_err(Error::io));
            tri!(f.end_array(w).map_err(Error::io));
            tri!(f.end_array_value(w).map_err(Error::io));
        }
        tri!(f.end_array(w).map_err(Error::io));
        tri!(f.end_array_value(w).map_err(Error::io));
        let items = row.2.iter();
        tri!(f.begin_array_value(w, false).map_err(Error::io));
        tri!(f.begin_array(w).map_err(Error::io));
        let first = items.as_slice().first().copied();
        if first.is_some() {
            tri!(f.begin_array_value(w, true).map_err(Error::io));
            tri!(f.begin_array(w).map_err(Error::io));
        }
        Ok((first, items))
    }
    #[inline(always)]
    fn stat_pair<K: Serialize, T: Serialize>(&mut self, key: &K, time: &T) -> Result<()> {
        tri!(self
            .formatter
            .begin_array_value(&mut self.writer, true)
            .map_err(Error::io));
        tri!(key.serialize(&mut *self));
        tri!(self
            .formatter
            .end_array_value(&mut self.writer)
            .map_err(Error::io));
        tri!(self
            .formatter
            .begin_array_value(&mut self.writer, false)
            .map_err(Error::io));
        tri!(time.serialize(&mut *self));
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
        fn sizes<'p, K: Serialize, T: Serialize>(
            self,
            row: &(&str, [(&str, u64); 6], Vec<(&'p K, &'p T)>),
        ) -> Result<Self::Ok> {
            let (first, iter) = tri!(self.stat_start(row));
            if let Some((key, time)) = first {
                tri!(self.stat_pair(key, time));
                tri!(self
                    .formatter
                    .end_array_value(&mut self.writer)
                    .map_err(Error::io));
                // The first pair was serialized using the prefix's opening bracket.
                let mut rest = iter;
                let _ = rest.next();
                for &(key, time) in rest {
                    tri!(self
                        .formatter
                        .begin_array_value(&mut self.writer, false)
                        .map_err(Error::io));
                    tri!(self
                        .formatter
                        .begin_array(&mut self.writer)
                        .map_err(Error::io));
                    tri!(self.stat_pair(key, time));
                    tri!(self
                        .formatter
                        .end_array_value(&mut self.writer)
                        .map_err(Error::io));
                }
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
