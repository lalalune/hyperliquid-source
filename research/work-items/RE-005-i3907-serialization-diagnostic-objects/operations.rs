//! Exercise the four checked source operations with a caller-supplied buffer.
use bincode::{
    config::{Configuration, Limit, LittleEndian, Varint},
    de::{read::SliceReader, Decoder, DecoderImpl},
    enc::write::{SizeWriter, Writer},
    error::{DecodeError, EncodeError},
    Decode,
};

type Bounded = Configuration<LittleEndian, Varint, Limit<4096>>;
type Input<'a> = DecoderImpl<SliceReader<'a>, Bounded, ()>;

#[no_mangle]
pub fn count(writer: &mut SizeWriter, bytes: &[u8]) -> Result<(), EncodeError> {
    writer.write(bytes)
}

#[no_mangle]
pub fn refund(reader: &mut Input<'_>, count: usize) {
    reader.unclaim_bytes_read(count)
}

struct Word(u64);

impl Decode<()> for Word {
    #[inline(never)]
    fn decode<D: Decoder<Context = ()>>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Word(u64::decode(d)?))
    }
}

#[no_mangle]
pub fn words(reader: &mut Input<'_>) -> Result<[u64; 4], DecodeError> {
    <[Word; 4]>::decode(reader).map(|a| a.map(|n| n.0))
}

#[no_mangle]
pub fn consumed(bytes: &[u8]) -> Result<(u64, usize), DecodeError> {
    let config = bincode::config::standard().with_limit::<4096>();
    let (word, n) = bincode::decode_from_slice::<Word, _>(bytes, config)?;
    Ok((word.0, n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn count_refund_and_consume() {
        let mut writer = SizeWriter::default();
        count(&mut writer, &[0; 7]).unwrap();
        assert_eq!(writer.bytes_written, 7);
        let cfg = bincode::config::standard().with_limit::<4096>();
        let mut d = DecoderImpl::new(SliceReader::new(&[0, 1, 2, 3]), cfg, ());
        d.claim_bytes_read(4096).unwrap();
        refund(&mut d, 4096);
        assert_eq!(words(&mut d).unwrap(), [0, 1, 2, 3]);
        assert_eq!(consumed(&[251, 0, 1, 77]).unwrap(), (256, 3));
        assert!(matches!(
            consumed(&[251, 0]),
            Err(DecodeError::UnexpectedEnd { .. })
        ));
    }

    #[test]
    #[should_panic(expected = "attempt to add with overflow")]
    fn count_overflow() {
        let mut w = SizeWriter {
            bytes_written: usize::MAX,
        };
        let _ = count(&mut w, &[1]);
    }

    #[test]
    #[should_panic(expected = "attempt to subtract with overflow")]
    fn refund_underflow() {
        let cfg = bincode::config::standard().with_limit::<4096>();
        let mut d = DecoderImpl::new(SliceReader::new(&[]), cfg, ());
        refund(&mut d, 1);
    }
}
