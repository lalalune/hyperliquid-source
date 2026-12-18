impl<'a, 'b, F: Formatter> Compound<'a, &'b mut Vec<u8>, F> {
    #[inline(always)]
    pub fn finish_fields(self) -> Result<()> {
        if let Self::Map { ser, state } = self {
            if !matches!(state, State::Empty) {
                return ser
                    .formatter
                    .end_object(&mut *ser.writer)
                    .map_err(Error::io);
            }
        }
        Ok(())
    }
}
