// Explicit compact output for the size projection.
#[doc(hidden)]
pub type StatsView<'a, 'p, K, T> = (&'a str, [(&'a str, u64); 6], Vec<(&'p K, &'p T)>);
#[doc(hidden)]
#[inline(always)]
pub fn format_sizes<A: Serialize, K: Serialize, T: Serialize>(
    data: &(A, &StatsView<'_, '_, K, T>),
) -> Result<String> {
    let mut vec = Vec::with_capacity(128);
    let mut output = Serializer::new(&mut vec);
    output.frame_sizes(data)?;
    // SAFETY: as in serde_json::to_string, CompactFormatter emits UTF-8.
    // The only direct writes here are itoa digits. No caller has access
    // to the private byte buffer.
    Ok(unsafe { String::from_utf8_unchecked(vec) })
}
impl<W: io::Write> Serializer<&mut W> {
    #[inline(always)]
    #[doc(hidden)]
    pub fn frame_sizes<A: Serialize, K: Serialize, T: Serialize>(
        &mut self,
        data: &(A, &StatsView<'_, '_, K, T>),
    ) -> Result<()> {
        tri!(self
            .formatter
            .begin_array(&mut self.writer)
            .map_err(Error::io));
        tri!(data.0.serialize(&mut *self));
        let row = data.1;
        tri!(self
            .formatter
            .begin_array_value(&mut self.writer, false)
            .map_err(Error::io));
        // The prefix only needs a reborrow. On an empty list its
        // output is already the buffer where we close the list.
        let cached = &mut *self.writer;
        let (first, mut iter) = tri!(Serializer::new(&mut *cached).stat_start(row));
        let last = if let Some((key, time)) = first {
            self.stat_pair(key, time)?;
            self.formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io)?;
            let _ = iter.next();
            for &(key, time) in iter {
                self.formatter
                    .begin_array_value(&mut self.writer, false)
                    .map_err(Error::io)?;
                self.formatter
                    .begin_array(&mut self.writer)
                    .map_err(Error::io)?;
                self.stat_pair(key, time)?;
                self.formatter
                    .end_array_value(&mut self.writer)
                    .map_err(Error::io)?;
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
