//! Clean-room `#![forbid(unsafe_code)]` reconstruction of node #115 FDE
//! `0x2967b00..0x2967d02` (`514 B`, FDE index `33711`, FDE VA `0xd728e8`,
//! `CIE 0xca6ed8`, `LSDA = None`, part of #3922 `evm-rpc`).
//!
//! The function writes a `[u128]` slice as a compact JSON array of `0x`-prefixed
//! hexadecimal quantity strings. Each element is formatted into an
//! uninitialized 128-byte stack buffer and then emitted as an escaped string.
//! The panic location embedded in the target names
//! `z_vendor/ruint/src/support/serde.rs:48:10`, so this is generic library code
//! instantiated by the node rather than first-party node logic.
//!
//! All names are descriptive placeholders grounded in observed layouts, format
//! templates, panic metadata and call edges, not recovered identifiers.

#![forbid(unsafe_code)]
use core::fmt::{self, Write as _};
use core::num::NonZeroUsize;
use std::io::{self, Write};

use ext::JsonError;

/// Two little-endian limbs: 16 bytes, but only 8-byte aligned (`movups` stores).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Quantity {
    limbs: [u64; 2],
}

impl From<u128> for Quantity {
    #[inline]
    fn from(value: u128) -> Self {
        Quantity {
            limbs: [value as u64, (value >> 64) as u64],
        }
    }
}

impl fmt::LowerHex for Quantity {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = u128::from(self.limbs[0]) | (u128::from(self.limbs[1]) << 64);
        fmt::LowerHex::fmt(&value, f)
    }
}

pub const TEXT_CAPACITY: usize = 128;

/// Written text: bytes at `+0x00`, length at `+0x80`.
#[repr(C)]
pub struct FilledText {
    buf: [u8; TEXT_CAPACITY],
    len: NonZeroUsize,
}

/// 136-byte stack string whose empty state is encoded only by a zero length
/// word, so creating one leaves the 128 text bytes unwritten, as in the target.
pub enum StackText {
    Empty,
    Filled(FilledText),
}

impl StackText {
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            StackText::Empty => 0,
            StackText::Filled(text) => text.len.get(),
        }
    }

    #[inline]
    pub fn bytes(&self) -> &[u8] {
        match self {
            StackText::Empty => &[],
            StackText::Filled(text) => &text.buf[..text.len.get()],
        }
    }
}

impl fmt::Write for StackText {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let start = self.len();
        let end = start + text.len();
        if end > TEXT_CAPACITY {
            return Err(fmt::Error);
        }
        let Some(new_len) = NonZeroUsize::new(end) else {
            return Ok(());
        };
        if let StackText::Empty = self {
            *self = StackText::Filled(FilledText { buf: [0; TEXT_CAPACITY], len: new_len });
        }
        if let StackText::Filled(filled) = self {
            filled.buf[start..end].copy_from_slice(text.as_bytes());
            filled.len = new_len;
        }
        Ok(())
    }
}

pub struct CompactFormatter;

pub struct Serializer<W, F> {
    writer: W,
    formatter: F,
}

pub struct ByteSink {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for ByteSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_all(buf).map(|()| buf.len())
    }

    #[inline(never)]
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        if self.bytes.len() + buf.len() > self.limit {
            return Err(io::Error::from(io::ErrorKind::OutOfMemory));
        }
        self.bytes.extend_from_slice(buf);
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Boundary stand-in for the registered `write_all` callee (`0x22f2f70`).
#[inline(never)]
fn put<W: Write>(writer: &mut W, bytes: &[u8]) -> io::Result<()> {
    core::hint::black_box(writer).write_all(bytes)
}

/// Boundary stand-in for the registered escaped-string callee (`0x25bf160`).
///
/// The text pointer and length are separate parameters: safe code cannot build
/// the target's unchecked `&str`, while the register arguments are identical.
#[inline(never)]
fn put_quoted<W: Write, F: ArrayFormatter>(
    writer: &mut W,
    formatter: &mut F,
    text: &StackText,
    len: usize,
) -> io::Result<()> {
    core::hint::black_box(formatter);
    put(writer, b"\"")?;
    put(writer, &text.bytes()[..len])?;
    put(writer, b"\"")
}

pub trait ArrayFormatter {
    #[inline]
    fn begin_array<W: Write>(&mut self, writer: &mut W) -> io::Result<()> {
        put(writer, b"[")
    }

    #[inline]
    fn end_array<W: Write>(&mut self, writer: &mut W) -> io::Result<()> {
        put(writer, b"]")
    }

    #[inline]
    fn begin_array_value<W: Write>(&mut self, writer: &mut W, first: bool) -> io::Result<()> {
        if first {
            Ok(())
        } else {
            put(writer, b",")
        }
    }

    #[inline]
    fn end_array_value<W: Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        Ok(())
    }
}

impl ArrayFormatter for CompactFormatter {}

/// Element-wise half of the serializer contract.
pub trait SequenceSink {
    type Error;

    fn element<T: Encode>(&mut self, value: &T) -> Result<(), Self::Error>;
    fn end(self) -> Result<(), Self::Error>;
}

/// The two serializer entry points this function depends on.
pub trait ValueSink: Sized {
    type Error;
    type Sequence: SequenceSink<Error = Self::Error>;

    fn sequence(self, len: Option<usize>) -> Result<Self::Sequence, Self::Error>;
    fn text(self, text: &StackText) -> Result<(), Self::Error>;

    #[inline]
    fn collect_sequence<I>(self, values: I) -> Result<(), Self::Error>
    where
        I: ExactSizeIterator,
        I::Item: Encode,
    {
        let mut values = values;
        let mut sequence = self.sequence(Some(values.len()))?;
        values.try_for_each(|value| sequence.element(&value))?;
        sequence.end()
    }
}

/// A value that can write itself to any [`ValueSink`].
pub trait Encode {
    fn encode<S: ValueSink>(&self, sink: S) -> Result<(), S::Error>;
}

impl Encode for Quantity {
    fn encode<S: ValueSink>(&self, sink: S) -> Result<(), S::Error> {
        let mut text = StackText::Empty;
        write!(text, "{:#x}", *self).unwrap();
        sink.text(&text)
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum State {
    Empty,
    First,
    Rest,
}

pub struct JsonSequence<'a, W, F> {
    ser: &'a mut Serializer<W, F>,
    state: State,
}

impl<'a, W: Write, F: ArrayFormatter> ValueSink for &'a mut Serializer<W, F> {
    type Error = JsonError;
    type Sequence = JsonSequence<'a, W, F>;

    #[inline]
    fn sequence(self, len: Option<usize>) -> Result<JsonSequence<'a, W, F>, JsonError> {
        let empty = len == Some(0);
        self.formatter
            .begin_array(&mut self.writer)
            .and_then(|()| {
                if empty {
                    self.formatter.end_array(&mut self.writer)
                } else {
                    Ok(())
                }
            })
            .map_err(JsonError::io)?;
        let state = if empty { State::Empty } else { State::First };
        Ok(JsonSequence { ser: self, state })
    }

    #[inline]
    fn text(self, text: &StackText) -> Result<(), JsonError> {
        put_quoted(&mut self.writer, &mut self.formatter, text, text.len()).map_err(JsonError::io)
    }
}

impl<W: Write, F: ArrayFormatter> SequenceSink for JsonSequence<'_, W, F> {
    type Error = JsonError;

    #[inline]
    fn element<T: Encode>(&mut self, value: &T) -> Result<(), JsonError> {
        self.ser
            .formatter
            .begin_array_value(&mut self.ser.writer, self.state == State::First)
            .map_err(JsonError::io)?;
        self.state = State::Rest;
        value.encode(&mut *self.ser)?;
        self.ser
            .formatter
            .end_array_value(&mut self.ser.writer)
            .map_err(JsonError::io)
    }

    #[inline]
    fn end(self) -> Result<(), JsonError> {
        match self.state {
            State::Empty => Ok(()),
            State::First | State::Rest => self
                .ser
                .formatter
                .end_array(&mut self.ser.writer)
                .map_err(JsonError::io),
        }
    }
}

/// Reconstructed target (`0x2967b00`): `rdi`/`rsi` carry the slice and `rdx`
/// the serializer; `rax` is null on success or the boxed error.
#[inline(never)]
pub fn serialize_u128_quantities<S: ValueSink>(values: &[u128], sink: S) -> Result<(), S::Error> {
    sink.collect_sequence(values.iter().copied().map(Quantity::from))
}

pub fn to_json(values: &[u128], limit: usize) -> Result<Vec<u8>, JsonError> {
    let mut sink = ByteSink { bytes: Vec::new(), limit };
    let mut ser = Serializer { writer: &mut sink, formatter: CompactFormatter };
    serialize_u128_quantities(values, &mut ser)?;
    Ok(sink.bytes)
}

fn main() {
    let values = core::hint::black_box(vec![0u128, 1, u128::MAX]);
    let limit = core::hint::black_box(4096);
    let _ = core::hint::black_box(to_json(&values, limit));
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    fn json(values: &[u128]) -> String {
        String::from_utf8(to_json(values, usize::MAX).unwrap()).unwrap()
    }

    #[test]
    fn layout_invariants_match_node115() {
        assert_eq!((size_of::<u128>(), align_of::<u128>()), (16, 16));
        assert_eq!((size_of::<Quantity>(), align_of::<Quantity>()), (16, 8));
        assert_eq!((size_of::<StackText>(), align_of::<StackText>()), (0x88, 8));
        assert_eq!(offset_of!(FilledText, buf), 0);
        assert_eq!(offset_of!(FilledText, len), 0x80);
        assert_eq!(size_of::<Result<(), JsonError>>(), 8);
        assert_eq!(size_of::<io::Result<()>>(), 8);
        assert_eq!(size_of::<CompactFormatter>(), 0);
    }

    #[test]
    fn empty_slice_is_an_empty_array() {
        assert_eq!(json(&[]), "[]");
    }

    #[test]
    fn elements_are_prefixed_hex_strings_with_single_commas() {
        assert_eq!(json(&[0]), r#"["0x0"]"#);
        assert_eq!(json(&[1, 0xabc, 1 << 64]), r#"["0x1","0xabc","0x10000000000000000"]"#);
        assert_eq!(
            json(&[u128::MAX]),
            r#"["0xffffffffffffffffffffffffffffffff"]"#
        );
    }

    #[test]
    fn every_truncated_sink_reports_the_io_error() {
        let values = [7u128, 0x1f];
        let full = json(&values).len();
        assert_eq!(to_json(&values, full).unwrap().len(), full);
        for limit in 0..full {
            let error = to_json(&values, limit).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
            assert_eq!(error.position(), (0, 0));
        }
        for limit in 0..2 {
            assert!(to_json(&[], limit).is_err());
        }
    }

    #[test]
    fn stack_text_accepts_128_bytes_and_rejects_129() {
        let mut text = StackText::Empty;
        assert_eq!((text.len(), text.bytes()), (0, &[][..]));
        text.write_str("").unwrap();
        assert_eq!(text.len(), 0);
        text.write_str(&"a".repeat(127)).unwrap();
        text.write_str("b").unwrap();
        assert_eq!(text.len(), TEXT_CAPACITY);
        assert_eq!(text.bytes()[127], b'b');
        assert!(text.write_str("c").is_err());
        assert_eq!(text.len(), TEXT_CAPACITY);
    }
}
