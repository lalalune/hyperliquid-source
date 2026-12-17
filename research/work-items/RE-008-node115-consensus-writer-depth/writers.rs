// Appended to the independently reconstructed signing writer unit.
// packed_time.rs is copied from the actual certificate caller crate.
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

impl Encode for Civil {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        let v = *self;
        Timestamp::from_packed_calendar(v.words, v.nanos).encode(e)
    }
}

#[repr(C)]
pub struct RefCount<'a> {
    pub header: [u64; 2],
    pub writer: &'a mut SizeWriter,
}
impl Encoder for RefCount<'_> {
    type W = SizeWriter;
    #[inline(always)]
    fn writer(&mut self) -> &mut SizeWriter {
        self.writer
    }
    #[inline(always)]
    fn set_key(&mut self, a: &[u8; 20]) -> Result<(), EncodeError> {
        self.writer().write(a)
    }
    #[inline(always)]
    fn enc_addr20(&mut self, a: &[u8; 20]) -> Result<(), EncodeError> {
        self.writer().write(a)
    }
    #[inline(always)]
    fn enc_variant_u32(&mut self, k: &u32) -> Result<(), EncodeError> {
        ref_word32(k, self)
    }
}

#[inline(never)]
pub fn ref_word32(p: &u32, e: &mut RefCount) -> Result<(), EncodeError> {
    let v = *p;
    if v < 251 {
        e.writer().write(&[v as u8])?;
    } else if v <= u16::MAX as u32 {
        e.writer().write(&[251])?;
        e.writer().write(&(v as u16).to_le_bytes())?;
    } else {
        e.writer().write(&[252])?;
        e.writer().write(&v.to_le_bytes())?;
    }
    Ok(())
}

pub fn time_buf(d: &Civil, e: &mut EncVec) -> Result<(), EncodeError> {
    d.encode(e)
}
pub fn time_count(d: &Civil, e: &mut EncSize) -> Result<(), EncodeError> {
    d.encode(e)
}
pub fn time_borrow(d: &Civil, e: &mut RefCount) -> Result<(), EncodeError> {
    d.encode(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projected_writes_and_counts() {
        assert_eq!(std::mem::size_of::<Civil>(), 12);
        assert_eq!(std::mem::offset_of!(Civil, nanos), 8);
        // UTC epoch, final seconds before it, Gregorian leap day and
        // the start of year one. Varint integers are little endian.
        let cases: &[(u32, u32, u32, u32, &[u8])] = &[
            (1970, 1, 0, 0, &[0, 0]),
            (1969, 365, 86_398, 251, &[3, 251, 251, 0]),
            (1970, 1, 125, 250, &[250, 250]),
            (1970, 1, 126, 65535, &[251, 252, 0, 251, 255, 255]),
            (1970, 1, 32768, 65536, &[252, 0, 0, 1, 0, 252, 0, 0, 1, 0]),
            (2000, 60, 0, 0, &[252, 0, 24, 118, 113, 0]),
            (
                1,
                1,
                0,
                u32::MAX,
                &[253, 255, 237, 35, 239, 28, 0, 0, 0, 252, 255, 255, 255, 255],
            ),
        ];
        for &(year, day, seconds, nanos, expected) in cases {
            let date = (year << 13) | (day << 4);
            let d = Civil {
                words: (u64::from(seconds) << 32) | u64::from(date),
                nanos,
            };
            let mut dest = EncVec {
                header: [1, 2],
                writer: VecWriter { buf: vec![17] },
            };
            time_buf(&d, &mut dest).unwrap();
            assert_eq!(&dest.writer.buf[1..], expected);
            let mut counter = EncSize {
                header: [1, 2],
                writer: SizeWriter { bytes_written: 1 },
            };
            time_count(&d, &mut counter).unwrap();
            assert_eq!(counter.writer.bytes_written, dest.writer.buf.len());
            let mut other = SizeWriter { bytes_written: 1 };
            time_borrow(
                &d,
                &mut RefCount {
                    header: [1, 2],
                    writer: &mut other,
                },
            )
            .unwrap();
            assert_eq!(other.bytes_written, counter.writer.bytes_written);
        }
    }

    #[test]
    fn nanosecond_count_overflow_after_the_prefix() {
        let mut counter = SizeWriter {
            bytes_written: usize::MAX - 2,
        };
        let d = Civil {
            words: (1970 << 13) | (1 << 4),
            nanos: 251,
        };
        let overflow = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            time_borrow(
                &d,
                &mut RefCount {
                    header: [0, 0],
                    writer: &mut counter,
                },
            )
        }));
        assert!(overflow.is_err());
        assert_eq!(counter.bytes_written, usize::MAX);
    }
}
