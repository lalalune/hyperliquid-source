//! Independent recovery of 0x41c6110's string-writing control flow.
//! The sink owns the source and vector storage. This models the native valid-vector
//! contract, not Rust's unstable ABI or a replacement allocator. Length is kept
//! separate from storage to permit offline overflow checks without huge objects.

/// Storage operations required by the recovered writer.
pub trait StringSink {
    fn capacity(&self) -> u64;
    fn len(&self) -> u64;
    /// Grow to exactly `capacity`, preserving bytes and length; false leaves all
    /// state unchanged. Called only with capacity greater than the old capacity.
    fn try_grow(&mut self, capacity: u64) -> bool;
    /// Append a header fragment; enough capacity has already been established.
    fn header(&mut self, bytes: &[u8]);
    /// Append `length` bytes from the source associated with this sink.
    fn body(&mut self, length: u64);
}

/// Native return registers (RAX, RDX). Tags 0/1 distinguish marker/data errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StringResult(pub u64, pub u64);
const WRITE_ERROR: u64 = 0x2600000003;

fn room<W: StringSink>(sink: &mut W, count: u64) -> bool {
    if count <= sink.capacity() - sink.len() {
        return true;
    }
    let Some(required) = sink.len().checked_add(count) else {
        return false;
    };
    let capacity = required.max(sink.capacity().wrapping_mul(2)).max(8);
    sink.try_grow(capacity)
}

/// Encode one string through the observed fallible writer, including partial
/// writes. Preconditions: len <= capacity <= i64::MAX and a source of `length`
/// bytes. A conforming sink rejects allocations exceeding i64::MAX. The native
/// header intentionally truncates length to u32; callers must enforce any
/// higher-level MessagePack length restriction themselves.
///
/// The native defensive infallible-reserve branches cannot be reached when
/// try_grow obeys its contract; violating sinks are outside this recovery.
pub fn write_string<W: StringSink>(sink: &mut W, length: u64) -> StringResult {
    assert!(sink.len() <= sink.capacity() && sink.capacity() <= i64::MAX as u64);
    let n = length as u32;
    let marker = match n {
        0..=31 => 0xa0 | n as u8,
        32..=255 => 0xd9,
        256..=65535 => 0xda,
        _ => 0xdb,
    };
    if !room(sink, 1) {
        return StringResult(0, WRITE_ERROR);
    }
    sink.header(&[marker]);
    let bytes = n.to_be_bytes();
    let tail: &[u8] = match n {
        0..=31 => &[],
        32..=255 => &bytes[3..],
        256..=65535 => &bytes[2..],
        _ => &bytes,
    };
    if !tail.is_empty() {
        if !room(sink, tail.len() as u64) {
            return StringResult(1, WRITE_ERROR);
        }
        sink.header(tail);
    }
    if !room(sink, length) {
        return StringResult(1, WRITE_ERROR);
    }
    if length != 0 {
        sink.body(length);
    }
    StringResult(2, 0)
}
