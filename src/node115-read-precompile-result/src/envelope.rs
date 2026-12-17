//! Independently recovered envelope of #115's serializer at 0x5af5570.
//! This exposes the observed helper boundary, not a complete MessagePack codec
//! or the native Rust ABI. Error words are opaque helper payloads.

/// Wire variants; the three failure variants have no serialized payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadPrecompileResult<'a> {
    Ok { gas_used: u64, bytes: &'a [u8] },
    OutOfGas,
    Error,
    UnexpectedError,
}

/// Services used by the envelope. Implementations must keep length <= capacity.
/// `reserve` must provide at least `additional` spare bytes or fail to return,
/// as the observed allocator does. `append_reserved` does not grow the buffer.
/// Value writers manage their own space and may leave partial output on error.
/// Their encoding, allocation policy and native layouts remain outside this API.
pub trait EnvelopeWriter {
    fn remaining(&self) -> usize;
    fn reserve(&mut self, additional: usize);
    fn append_reserved(&mut self, bytes: &[u8]);
    fn write_gas(&mut self, value: u64) -> Result<(), [u64; 2]>;
    fn write_bytes(&mut self, value: &[u8]) -> Result<(), [u64; 3]>;
}

fn append(writer: &mut impl EnvelopeWriter, bytes: &[u8]) {
    if writer.remaining() < bytes.len() {
        writer.reserve(bytes.len());
    }
    writer.append_reserved(bytes);
}

/// Append the observed enum envelope, preserving writer order and error words.
/// `struct_as_map` represents the target's valid boolean at serializer +0x1b.
/// The return value models success or the three meaningful error words; it
/// deliberately does not claim native result layout or untouched padding.
pub fn write_envelope(
    value: ReadPrecompileResult<'_>,
    struct_as_map: bool,
    writer: &mut impl EnvelopeWriter,
) -> Result<(), [u64; 3]> {
    let (gas_used, bytes) = match value {
        ReadPrecompileResult::Ok { gas_used, bytes } => (gas_used, bytes),
        unit => {
            let name: &[u8] = match unit {
                ReadPrecompileResult::OutOfGas => b"OutOfGas",
                ReadPrecompileResult::Error => b"Error",
                ReadPrecompileResult::UnexpectedError => b"UnexpectedError",
                ReadPrecompileResult::Ok { .. } => unreachable!(),
            };
            append(writer, &[0xa0 | name.len() as u8]);
            append(writer, name);
            return Ok(());
        }
    };
    append(writer, &[0x81]);
    append(writer, &[0xa2]);
    append(writer, b"Ok");
    append(writer, &[if struct_as_map { 0x82 } else { 0x92 }]);
    if struct_as_map {
        append(writer, &[0xa8]);
        append(writer, b"gas_used");
    }
    writer
        .write_gas(gas_used)
        .map_err(|[code, payload]| [0x8000_0000_0000_0000, code, payload])?;
    if struct_as_map {
        append(writer, &[0xa5]);
        append(writer, b"bytes");
    }
    writer.write_bytes(bytes)
}
