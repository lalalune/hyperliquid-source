// The generic request and range formatters remain available for comparison.
impl<W: io::Write, F: Formatter> Serializer<W, F> {
    // As for the six statistics, keep the following length reads visible.
    fn prune_prefix<'v, T: Serialize>(
        &mut self,
        parts: &(&str, u64, u64, &'v Vec<T>),
    ) -> Result<core::slice::Iter<'v, T>> {
        let f = &mut self.formatter;
        let w = &mut self.writer;
        tri!(f.begin_array(w).map_err(Error::io));
        tri!(f.begin_array_value(w, true).map_err(Error::io));
        tri!(format_escaped_str(w, f, parts.0).map_err(Error::io));
        tri!(f.end_array_value(w).map_err(Error::io));
        let original = parts.1;
        tri!(f.begin_array_value(w, false).map_err(Error::io));
        tri!(count(w, original).map_err(Error::io));
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::AcqRel);
        tri!(f.end_array_value(w).map_err(Error::io));
        let remaining = parts.2;
        tri!(f.begin_array_value(w, false).map_err(Error::io));
        tri!(count(w, remaining).map_err(Error::io));
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::AcqRel);
        tri!(f.end_array_value(w).map_err(Error::io));
        let ranges = parts.3;
        tri!(f.begin_array_value(w, false).map_err(Error::io));
        let iter = ranges.iter();
        tri!(f.begin_array(w).map_err(Error::io));
        Ok(iter)
    }
}

#[doc(hidden)]
#[inline(always)]
pub fn format_pruned<A: Serialize, T: Serialize>(
    data: &(A, (&str, u64, u64, &Vec<T>)),
) -> Result<String> {
    let mut v = Vec::with_capacity(128);
    Serializer::new(&mut v).frame_pruned(data)?;
    // SAFETY: CompactFormatter produces UTF-8, as in serde_json::to_string.
    // Decimal count writes are ASCII and the buffer is private.
    Ok(unsafe { String::from_utf8_unchecked(v) })
}
impl<W: io::Write> Serializer<&mut W> {
    #[inline(always)]
    #[doc(hidden)]
    pub fn frame_pruned<A: Serialize, T: Serialize>(
        &mut self,
        data: &(A, (&str, u64, u64, &Vec<T>)),
    ) -> Result<()> {
        tri!(self
            .formatter
            .begin_array(&mut self.writer)
            .map_err(Error::io));
        tri!(data.0.serialize(&mut *self));
        let fields = &data.1;
        tri!(self
            .formatter
            .begin_array_value(&mut self.writer, false)
            .map_err(Error::io));
        // Preserve the prefix output on the empty path. A range can
        // serialize recursively, so take the writer again after the loop.
        let cached = &mut *self.writer;
        let mut iter = tri!(Serializer::new(&mut *cached).prune_prefix(fields));
        let last = if let Some(range) = iter.next() {
            self.formatter
                .begin_array_value(&mut self.writer, true)
                .map_err(Error::io)?;
            range.serialize(&mut *self)?;
            self.formatter
                .end_array_value(&mut self.writer)
                .map_err(Error::io)?;
            for item in iter {
                self.formatter
                    .begin_array_value(&mut self.writer, false)
                    .map_err(Error::io)?;
                item.serialize(&mut *self)?;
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
