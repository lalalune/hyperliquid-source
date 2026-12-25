#[doc(hidden)]
pub enum ReportEntry<'a, M, K, V> {
    Snapshot(&'a M),
    Diff(&'a K, &'a V),
}
#[doc(hidden)]
pub trait AccountRecord {
    type Book: Serialize;
    type Key: Serialize;
    type State: Serialize;
    fn view(&self) -> ReportEntry<'_, Self::Book, Self::Key, Self::State>;
}
#[doc(hidden)]
pub trait AccountBatch {
    type Item: AccountRecord;
    fn items(&self) -> &[Self::Item];
}
#[doc(hidden)]
#[inline(always)]
pub fn format_account<A: Serialize, B: AccountBatch>(data: &(A, B)) -> Result<String> {
    let mut buf = Vec::with_capacity(128);
    let mut s = Serializer::new(&mut buf);
    s.emit_batch(data)?;
    // SAFETY: as in serde_json::to_string, the compact formatter
    // emits UTF-8 and does not expose its output buffer to callers.
    Ok(unsafe { String::from_utf8_unchecked(buf) })
}
impl<W: io::Write> Serializer<&mut W> {
    #[inline(always)]
    #[doc(hidden)]
    pub fn emit_batch<A: Serialize, B: AccountBatch>(&mut self, data: &(A, B)) -> Result<()> {
        tri!(self
            .formatter
            .begin_array(&mut self.writer)
            .map_err(Error::io));
        tri!(data.0.serialize(&mut *self));
        let items = data.1.items();
        tri!(self
            .formatter
            .begin_array_value(&mut self.writer, false)
            .map_err(Error::io));
        // The opening array shares its writer with the first header.
        // An empty batch can close directly without initializing the loop.
        let cached = &mut *self.writer;
        tri!(CompactFormatter.begin_array(cached).map_err(Error::io));
        let mut iter = items.iter();
        let last = if let Some(head) = iter.next() {
            match head.view() {
                ReportEntry::Snapshot(book) => {
                    let w = &mut *cached;
                    tri!(CompactFormatter.begin_object(w).map_err(Error::io));
                    tri!(
                        format_escaped_str(&mut &mut *w, &mut self.formatter, "Snapshot")
                            .map_err(Error::io)
                    );
                    tri!(CompactFormatter.begin_object_value(w).map_err(Error::io));
                    tri!(book.serialize(&mut *self));
                }
                ReportEntry::Diff(key, state) => {
                    let w = &mut *cached;
                    tri!(CompactFormatter.begin_object(w).map_err(Error::io));
                    tri!(
                        format_escaped_str(&mut &mut *w, &mut self.formatter, "Diff")
                            .map_err(Error::io)
                    );
                    tri!(CompactFormatter.begin_object_value(w).map_err(Error::io));
                    tri!(CompactFormatter.begin_array(w).map_err(Error::io));
                    tri!(key.serialize(&mut *self));
                    tri!(self
                        .formatter
                        .begin_array_value(&mut self.writer, false)
                        .map_err(Error::io));
                    tri!(state.serialize(&mut *self));
                    tri!(self
                        .formatter
                        .end_array(&mut self.writer)
                        .map_err(Error::io));
                }
            }
            tri!(self
                .formatter
                .end_object(&mut self.writer)
                .map_err(Error::io));
            tri!(self.tail(iter))
        } else {
            cached
        };
        tri!(CompactFormatter.end_array(last).map_err(Error::io));
        tri!(self
            .formatter
            .end_array_value(&mut self.writer)
            .map_err(Error::io));
        self.formatter
            .end_array(&mut self.writer)
            .map_err(Error::io)
    }
    #[inline]
    fn tail<'a, I: AccountRecord>(
        &'a mut self,
        iter: core::slice::Iter<'_, I>,
    ) -> Result<&'a mut W> {
        for next in iter {
            tri!(self
                .formatter
                .begin_array_value(&mut self.writer, false)
                .map_err(Error::io));
            match next.view() {
                ReportEntry::Snapshot(book) => {
                    let w = &mut *self.writer;
                    tri!(CompactFormatter.begin_object(w).map_err(Error::io));
                    tri!(
                        format_escaped_str(&mut &mut *w, &mut self.formatter, "Snapshot")
                            .map_err(Error::io)
                    );
                    tri!(CompactFormatter.begin_object_value(w).map_err(Error::io));
                    tri!(book.serialize(&mut *self));
                }
                ReportEntry::Diff(key, state) => {
                    let w = &mut *self.writer;
                    tri!(CompactFormatter.begin_object(w).map_err(Error::io));
                    tri!(
                        format_escaped_str(&mut &mut *w, &mut self.formatter, "Diff")
                            .map_err(Error::io)
                    );
                    tri!(CompactFormatter.begin_object_value(w).map_err(Error::io));
                    tri!(CompactFormatter.begin_array(w).map_err(Error::io));
                    tri!(key.serialize(&mut *self));
                    tri!(self
                        .formatter
                        .begin_array_value(&mut self.writer, false)
                        .map_err(Error::io));
                    tri!(state.serialize(&mut *self));
                    tri!(self
                        .formatter
                        .end_array(&mut self.writer)
                        .map_err(Error::io));
                }
            }
            tri!(self
                .formatter
                .end_object(&mut self.writer)
                .map_err(Error::io));
        }
        Ok(&mut *self.writer)
    }
}
