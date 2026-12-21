#[doc(hidden)]
#[inline(always)]
pub fn format_items<A: Serialize, K: Serialize>(data: &(A, (&str, &Vec<&K>))) -> Result<String> {
    let mut v = Vec::with_capacity(128);
    Serializer::new(&mut v).frame_items(data)?;
    // SAFETY: the compact formatter only writes valid UTF-8 into its
    // private vector, with the same constraint as serde_json::to_string.
    Ok(unsafe { String::from_utf8_unchecked(v) })
}
impl<W: io::Write> Serializer<&mut W> {
    #[inline(always)]
    #[doc(hidden)]
    pub fn frame_items<A: Serialize, K: Serialize>(
        &mut self,
        data: &(A, (&str, &Vec<&K>)),
    ) -> Result<()> {
        tri!(self
            .formatter
            .begin_array(&mut self.writer)
            .map_err(Error::io));
        tri!(data.0.serialize(&mut *self));
        let parts = &data.1;
        tri!(self
            .formatter
            .begin_array_value(&mut self.writer, false)
            .map_err(Error::io));
        // Empty input can close the array directly using the prefix writer.
        let cached = &mut *self.writer;
        let mut iter = tri!(Serializer::new(&mut *cached).begin_tagged(
            &parts.0,
            || parts.1,
            |w, f, list| {
                let iter = list.iter();
                f.begin_array(w)?;
                Ok(iter)
            }
        ));
        let last = if let Some(&item) = iter.next() {
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, true)
                .map_err(Error::io));
            tri!(item.serialize(&mut *self));
            tri!(self
                .formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io));
            for &item in iter {
                tri!(self
                    .formatter
                    .begin_array_value(&mut self.writer, false)
                    .map_err(Error::io));
                tri!(item.serialize(&mut *self));
                tri!(self
                    .formatter
                    .end_array_value(&mut self.writer)
                    .map_err(Error::io));
            }
            &mut *self.writer
        } else {
            cached
        };
        CompactFormatter.end_array(last).map_err(Error::io)?;
        self.formatter
            .end_array_value(&mut self.writer)
            .map_err(Error::io)?;
        self.formatter
            .end_array(&mut self.writer)
            .map_err(Error::io)?;
        self.formatter
            .end_array_value(&mut self.writer)
            .map_err(Error::io)?;
        self.formatter
            .end_array(&mut self.writer)
            .map_err(Error::io)
    }
}
