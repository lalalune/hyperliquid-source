//! Runs the fork's decoder on the rest of the slice with the same charge.
use crate::DecoderImpl;
use crate::scalar::SliceReader;
use bincode_fork::{DecodeError, DecoderImpl as Fork, SliceReader as ForkReader, standard};

pub fn with_fork<T>(
    decoder: &mut DecoderImpl<SliceReader<'_>>,
    read: impl FnOnce(&mut Fork<ForkReader<'_>>) -> Result<T, DecodeError>,
) -> Result<T, DecodeError> {
    let config = match decoder.config.limit {
        Some(limit) => standard().with_limit_bytes(limit as u64),
        None => standard(),
    };
    let reader = ForkReader::new(decoder.reader.slice);
    let mut inner = Fork::with_initial_bytes_read(reader, config, decoder.bytes_read as u64);
    let value = read(&mut inner);
    decoder.reader.slice = inner.reader().remaining();
    decoder.bytes_read = inner.bytes_read() as usize;
    value
}
