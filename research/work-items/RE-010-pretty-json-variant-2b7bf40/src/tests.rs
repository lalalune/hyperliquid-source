use super::{fixtures::Call::*, target::begin, *};
use std::mem::{offset_of, size_of, MaybeUninit};
use std::panic::{catch_unwind, AssertUnwindSafe};

#[test]
fn layout() {
    assert_eq!(size_of::<Serializer>(), 40);
    assert_eq!(offset_of!(Serializer, buf), 0);
    assert_eq!(offset_of!(Serializer, indent), 8);
    assert_eq!(offset_of!(Serializer, depth), 24);
    assert_eq!(offset_of!(Serializer, has_value), 32);
    assert_eq!(size_of::<Compound>(), 16);
    assert_eq!(offset_of!(Compound, tag), 0);
    assert_eq!(offset_of!(Compound, state), 1);
    assert_eq!(offset_of!(Compound, ser), 8);
}

fn write(buf: &mut Vec<u8>, indent: &[u8], depth: usize, key: &[u8; 4]) -> Vec<fixtures::Call> {
    fixtures::take();
    let mut s = Serializer { buf, indent, depth, has_value: true };
    let addr = std::ptr::addr_of!(s);
    let mut out = MaybeUninit::uninit();
    begin(&mut out, &mut s, key);
    // SAFETY: begin initializes the result on every normal return.
    let compound = unsafe { out.assume_init() };
    assert_eq!((compound.tag, compound.state), (0, 1));
    assert!(std::ptr::eq(compound.ser, addr));
    assert!(!compound.ser.has_value);
    assert_eq!(compound.ser.depth, depth + 2);
    assert_eq!(compound.ser.indent, indent);
    fixtures::take()
}

fn append(bytes: &[u8]) -> fixtures::Call {
    Append(bytes.to_vec())
}

fn escape(prefix: &[u8], key: &[u8]) -> fixtures::Call {
    Escape { prefix: prefix.to_vec(), key: key.to_vec() }
}

#[test]
fn exact_sequence_with_prefix_and_three_indents() {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(b"p:");
    let calls = write(&mut buf, b"  ", 2, b"Book");
    assert_eq!(calls, [
        append(b"{"), append(b"\n"), append(b"  "), append(b"  "), append(b"  "),
        append(b"\""), escape(b"p:{\n      \"", b"Book"), append(b"\""), append(b": "), append(b"{"),
    ]);
    assert_eq!(buf, b"p:{\n      \"Book\": {");
    assert_eq!(buf.capacity(), 64);
}

#[test]
fn empty_indent_keeps_newline_and_maximum_successful_depth() {
    let mut buf = Vec::with_capacity(11);
    let calls = write(&mut buf, b"", usize::MAX - 2, b"zero");
    assert_eq!(calls, [
        append(b"{"), append(b"\n"), append(b"\""), escape(b"{\n\"", b"zero"),
        append(b"\""), append(b": "), append(b"{"),
    ]);
    assert_eq!(buf, b"{\n\"zero\": {");
    assert_eq!(buf.len(), buf.capacity());
}

#[test]
fn empty_vector_allocates_then_grows() {
    let mut buf = Vec::new();
    let calls = write(&mut buf, b"", 0, b"item");
    assert_eq!(calls, [
        Grow { len: 0, extra: 1, from: 0, to: 8 },
        append(b"{"), append(b"\n"), append(b"\""), escape(b"{\n\"", b"item"), append(b"\""),
        Grow { len: 8, extra: 2, from: 8, to: 16 }, append(b": "), append(b"{"),
    ]);
    assert_eq!(buf, b"{\n\"item\": {");
}

#[test]
fn each_reserve_edge_and_exact_fit() {
    // Prefix length 32 prevents a second growth. Include one spare byte
    // for both two-byte writes and an allocation inside the key writer.
    for spare in 0..=14 {
        let mut buf = Vec::with_capacity(32 + spare);
        buf.resize(32, b'x');
        let calls = write(&mut buf, b"--", 0, b"name");
        assert_eq!(&buf[..32], &[b'x'; 32]);
        assert_eq!(&buf[32..], b"{\n--\"name\": {");
        let growth: Vec<_> = calls.iter().filter(|c| matches!(c, Grow { .. })).collect();
        let site = match spare {
            0 | 1 | 4 | 9 | 12 => Some((spare, 1)),
            2 | 3 => Some((2, 2)),
            10 | 11 => Some((10, 2)),
            5..=8 | 13..=14 => None,
            _ => unreachable!(),
        };
        if let Some((offset, extra)) = site {
            let from = 32 + spare;
            assert_eq!(growth, [&Grow { len: 32 + offset, extra, from, to: 2 * from }]);
        } else {
            assert!(growth.is_empty());
        }
        assert_eq!(buf.capacity(), (32 + spare) * if spare < 13 { 2 } else { 1 });
    }
}

#[test]
fn empty_indent_quote_at_capacity() {
    let mut buf = Vec::with_capacity(2);
    let calls = write(&mut buf, b"", 7, b"test");
    assert_eq!(calls[2], Grow { len: 2, extra: 1, from: 2, to: 8 });
    assert_eq!(buf, b"{\n\"test\": {");
}

#[test]
fn loop_grows_repeatedly_and_copies_full_slices() {
    let mut buf = Vec::with_capacity(2);
    let indent = b"abcdefghijk";
    let calls = write(&mut buf, indent, 4, b"loop");
    let mut expected = b"{\n".to_vec();
    expected.extend(indent.repeat(5));
    expected.extend_from_slice(b"\"loop\": {");
    assert_eq!(buf, expected);
    assert_eq!(calls.iter().filter(|c| **c == append(indent)).count(), 5);
    let growth: Vec<_> = calls.iter().filter(|c| matches!(c, Grow { .. })).collect();
    assert_eq!(growth, [
        &Grow { len: 2, extra: 11, from: 2, to: 13 },
        &Grow { len: 13, extra: 11, from: 13, to: 26 },
        &Grow { len: 24, extra: 11, from: 26, to: 52 },
        &Grow { len: 46, extra: 11, from: 52, to: 104 },
    ]);
}

#[test]
fn escape_special_bytes_and_reload_length() {
    let mut buf = Vec::with_capacity(4);
    let key = b"\"\\\n\x1f";
    let calls = write(&mut buf, b"\t", 0, key);
    assert_eq!(calls[4], escape(b"{\n\t\"", key));
    assert_eq!(buf, b"{\n\t\"\\\"\\\\\\n\\u001f\": {");
    assert!(buf.capacity() > 4);
}

#[test]
fn short_escapes_and_plain_runs() {
    for (key, expected) in [
        (b"\x08\t\x0c\r", &b"\\b\\t\\f\\r"[..]),
        (b"a\0/b", &b"a\\u0000/b"[..]),
        (b"\xf0\x9f\x8c\x8d", &b"\xf0\x9f\x8c\x8d"[..]),
    ] {
        let mut buf = Vec::new();
        write(&mut buf, b"", 1, key);
        assert_eq!(buf, [&b"{\n\""[..], expected, b"\": {"].concat());
    }
}

fn unwind(s: &mut Serializer, expected: &str) -> Vec<fixtures::Call> {
    fixtures::take();
    let error = catch_unwind(AssertUnwindSafe(|| {
        begin(&mut MaybeUninit::uninit(), s, b"fail");
    })).unwrap_err();
    assert_eq!(error.downcast_ref::<&str>().copied(), Some(expected));
    fixtures::take()
}

#[test]
fn first_overflow_leaves_state_and_buffer_untouched() {
    let mut buf = b"old".to_vec();
    let mut s = Serializer { buf: &mut buf, indent: b" ", depth: usize::MAX, has_value: true };
    assert!(unwind(&mut s, "attempt to add with overflow").is_empty());
    assert_eq!(s.depth, usize::MAX);
    assert!(s.has_value);
    assert_eq!(buf, b"old");
}

#[test]
fn second_overflow_after_separator() {
    let mut buf = Vec::with_capacity(16);
    let mut s = Serializer { buf: &mut buf, indent: b"", depth: usize::MAX - 1, has_value: true };
    assert_eq!(unwind(&mut s, "attempt to add with overflow"), [
        append(b"{"), append(b"\n"), append(b"\""), escape(b"{\n\"", b"fail"),
        append(b"\""), append(b": "),
    ]);
    assert_eq!(s.depth, usize::MAX);
    assert!(!s.has_value);
    assert_eq!(buf, b"{\n\"fail\": ");
}

#[test]
fn writer_unwind_stops_before_closing_quote() {
    let mut buf = Vec::with_capacity(16);
    let mut s = Serializer { buf: &mut buf, indent: b" ", depth: 0, has_value: false };
    fixtures::fail_next_escape();
    assert_eq!(unwind(&mut s, "injected writer failure"), [
        append(b"{"), append(b"\n"), append(b" "), append(b"\""), escape(b"{\n \"", b"fail"),
    ]);
    assert_eq!(s.depth, 1);
    assert!(!s.has_value);
    assert_eq!(buf, b"{\n \"");
}
