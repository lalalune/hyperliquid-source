impl<R: Reader> Decoder for DecoderImpl<R, Configuration> {
    type R = R;
    type C = Configuration;
    #[inline]
    fn length(&mut self) -> Result<usize, DecodeError> {
        Ok(u64::decode(self)? as usize)
    }
    #[inline]
    fn reader(&mut self) -> &mut Self::R {
        &mut self.reader
    }
    #[inline]
    fn config(&self) -> &Self::C {
        &self.config
    }
    #[inline]
    fn claim_bytes_read(&mut self, n: usize) -> Result<(), DecodeError> {
        if let Some(limit) = self.config.limit() {
            self.bytes_read = self
                .bytes_read
                .checked_add(n)
                .ok_or_else(|| DecodeError::LimitExceeded)?;
            if self.bytes_read > limit {
                Err(DecodeError::LimitExceeded)
            } else {
                Ok(())
            }
        } else {
            Ok(())
        }
    }
    #[inline]
    fn unclaim_bytes_read(&mut self, n: usize) {
        if self.config.limit().is_some() {
            self.bytes_read -= n;
        }
    }
}
