// Appended to the pinned clean-room consensus writer unit (`write.rs`) with
// `src/node115-certificate-caller/src/packed_time.rs` copied alongside it.
// Matches node #115 `0x4eca830..0x4eca952` (`290 B`, VecWriter) and
// `0x4eca960..0x4ecaa82` (`290 B`, SizeWriter).
mod packed_time;

#[derive(Clone, Copy)]
#[repr(C, packed(4))]
pub struct Civil {
    pub words: u64,
    pub nanos: u32,
}

pub struct Timestamp {
    pub seconds: i64,
    pub nanos: u32,
}

impl Encode for Timestamp {
    #[inline(always)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        let writer = e.writer();
        let seconds = self.seconds;
        let value = if seconds < 0 {
            !(seconds as u64) * 2 + 1
        } else {
            (seconds as u64) * 2
        };
        writer.write_u64(value)?;
        e.enc_variant_u32(&self.nanos)?;
        Ok(())
    }
}

#[inline(never)]
pub fn civil_encode_alt<E: Encoder>(c: &Civil, e: &mut E) -> Result<(), EncodeError> {
    let v = *c;
    let ts = Timestamp::from_packed_calendar(v.words, v.nanos);
    ts.encode(e)?;
    Ok(())
}

pub fn time290_vec(d: &Civil, e: &mut EncVec) -> Result<(), EncodeError> {
    civil_encode_alt(d, e)
}

pub fn time290_size(d: &Civil, e: &mut EncSize) -> Result<(), EncodeError> {
    civil_encode_alt(d, e)
}
