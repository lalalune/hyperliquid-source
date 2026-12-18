    #[inline(always)]
    fn take_fixed(&mut self, dst: &mut [u8]) -> Result<(), DecodeError> {
        if dst.len() > self.slice.len() {
            return Err(DecodeError::UnexpectedEnd { additional: dst.len() - self.slice.len() });
        }
        let (head, rest) = self.slice.split_at(dst.len());
        self.slice = rest;
        dst.copy_from_slice(head);
        Ok(())
    }
