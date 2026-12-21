#[doc(hidden)]
#[inline(always)]
pub fn format_items<A: Serialize, K: Serialize>(
    data: &(A, (&str, &Vec<(&K, Vec<&K>)>)),
) -> Result<String> {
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
        data: &(A, (&str, &Vec<(&K, Vec<&K>)>)),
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
        let iter = tri!(Serializer::new(&mut *cached).group_start(parts));
        let last = if iter.len() != 0 {
            let mut first = true;
            for item in iter {
                // The first group needs no separator. Later groups take
                // the writer again after emitting the comma.
                let prior = &mut *self.writer;
                let w = if first {
                    prior
                } else {
                    tri!(CompactFormatter
                        .begin_array_value(prior, false)
                        .map_err(Error::io));
                    &mut *self.writer
                };
                first = false;
                tri!(CompactFormatter.begin_array(w).map_err(Error::io));
                tri!(self
                    .formatter
                    .begin_array_value(&mut self.writer, true)
                    .map_err(Error::io));
                tri!(item.0.serialize(&mut *self));
                tri!(self
                    .formatter
                    .end_array_value(&mut self.writer)
                    .map_err(Error::io));
                use serde::ser::SerializeSeq;
                // Capture the slice before starting the second tuple field.
                let mut txs = item.1.iter();
                tri!(self
                    .formatter
                    .begin_array_value(&mut self.writer, false)
                    .map_err(Error::io));

                let mut seq = tri!(serde::Serializer::serialize_seq(
                    &mut *self,
                    Some(txs.len())
                ));
                // A separate first element keeps its failure path in the same
                // exception range as the block key.
                if let Some(tx) = txs.next() {
                    tri!(seq.serialize_element(tx));
                    for tx in txs {
                        tri!(seq.serialize_element(tx));
                    }
                }
                tri!(seq.end());
                tri!(self
                    .formatter
                    .end_array_value(&mut self.writer)
                    .map_err(Error::io));
                self.formatter
                    .end_array(&mut self.writer)
                    .map_err(Error::io)?;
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
