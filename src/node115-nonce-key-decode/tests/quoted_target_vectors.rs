//! RE-010 #3914: node #115 target-run vectors for the quoted nonce-key field.
//!
//! Every expected row is an output of the original #115 bytes of the field
//! reader 0x1e3e180, the strict scanner 0x5c56b60 with its escape helpers, the
//! fixed-width visitor 0x26fa2a0 and the hex decoder 0x2eabce0, run offline by
//! research/work-items/RE-010-node115-nonce-quoted-field-target-vectors/verify.py.
//! Set `NONCE_QUOTED_TARGET_VECTORS` to another directory for that packet's
//! corrupted-vector controls.
#![cfg(feature = "quoted")]

use node115_json_string_scanner::{scan, scan_utf8, Output, TextOutput};
use node115_nonce_key_decode::quoted::{read_key, FieldError};
use node115_nonce_key_decode::{decode_key, Error};
use std::path::PathBuf;

const ROWS: usize = 3871;

fn vectors() -> String {
    let dir = std::env::var_os("NONCE_QUOTED_TARGET_VECTORS")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../research/work-items/RE-010-node115-nonce-quoted-field-target-vectors")
        });
    std::fs::read_to_string(dir.join("vectors.tsv")).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// The target's error records carry the index handed to the line/column
/// helper. Every positioned error sits at the model's final cursor, except
/// that exhaustion is reported at the input length (`min(cursor + 1, len)`).
fn expected(model: Result<[u8; 20], FieldError>, cursor: usize, len: usize) -> String {
    match model {
        Ok(key) => format!(
            "ok:{}",
            key.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ),
        Err(FieldError::Exhausted) => format!("syntax:5@{len}"),
        Err(FieldError::ExpectedQuote) => format!("type@{cursor}"),
        Err(FieldError::String(code)) => format!("syntax:{code}@{cursor}"),
        Err(FieldError::Conversion(Error::Length { payload_bytes })) => {
            format!("len:{payload_bytes}@{cursor}")
        }
        Err(FieldError::Conversion(Error::InvalidByte { index, byte })) => {
            format!("byte:{byte:02x}:{index}@{cursor}")
        }
    }
}

/// Plausible alternative readers, each of which the target rows must refute.
#[derive(Clone, Copy, Default)]
struct Alter {
    /// Check UTF-8 after the closing quote, as the text scanner does.
    utf8_check: bool,
    /// Also skip form feed, as `u8::is_ascii_whitespace` does.
    form_feed_is_whitespace: bool,
    /// Keep the caller's stale scratch bytes instead of clearing them.
    keep_scratch: bool,
}

fn altered(
    input: &[u8],
    cursor: &mut usize,
    scratch: &mut Vec<u8>,
    a: Alter,
) -> Result<[u8; 20], FieldError> {
    while let Some(&b) = input.get(*cursor) {
        if !(matches!(b, b' ' | b'\t' | b'\r' | b'\n') || (a.form_feed_is_whitespace && b == 0x0c))
        {
            break;
        }
        *cursor += 1;
    }
    match input.get(*cursor) {
        None => return Err(FieldError::Exhausted),
        Some(b'"') => *cursor += 1,
        _ => return Err(FieldError::ExpectedQuote),
    }
    if !a.keep_scratch {
        scratch.clear();
    }
    let bytes: Vec<u8> = if a.utf8_check {
        match scan_utf8(input, cursor, scratch).map_err(|e| FieldError::String(e.code))? {
            TextOutput::Borrowed(s) | TextOutput::Scratch(s) => s.as_bytes().to_vec(),
        }
    } else {
        match scan(input, cursor, scratch).map_err(|e| FieldError::String(e.code))? {
            Output::Borrowed(b) | Output::Scratch(b) => b.to_vec(),
        }
    };
    decode_key(&bytes).map_err(FieldError::Conversion)
}

#[test]
fn read_key_matches_target_0x1e3e180() {
    let text = vectors();
    let alterations = [
        Alter {
            utf8_check: true,
            ..Alter::default()
        },
        Alter {
            form_feed_is_whitespace: true,
            ..Alter::default()
        },
        Alter {
            keep_scratch: true,
            ..Alter::default()
        },
    ];
    let (mut rows, mut refuted) = (0, [0usize; 3]);
    for line in text.lines().skip(1) {
        let c: Vec<&str> = line.split('\t').collect();
        assert_eq!(c.len(), 7, "{line}");
        let input = unhex(c[0]);
        let start: usize = c[1].parse().unwrap();
        let (want_cursor, want_scratch) = (c[5].parse::<usize>().unwrap(), unhex(c[6]));
        let (mut cursor, mut scratch) = (start, unhex(c[2]));
        let model = read_key(&input, &mut cursor, &mut scratch);
        assert_eq!(
            (cursor, &scratch),
            (want_cursor, &want_scratch),
            "{line}: cursor and scratch, model {model:x?}"
        );
        assert_eq!(expected(model, cursor, input.len()), c[4], "{line}: result");
        let (mut ref_cursor, mut ref_scratch) = (start, unhex(c[2]));
        let reference = altered(&input, &mut ref_cursor, &mut ref_scratch, Alter::default());
        assert_eq!(
            (reference, ref_cursor, &ref_scratch),
            (model, cursor, &scratch),
            "{line}: reference"
        );
        for (count, a) in refuted.iter_mut().zip(alterations) {
            let (mut alt_cursor, mut alt_scratch) = (start, unhex(c[2]));
            let alt = altered(&input, &mut alt_cursor, &mut alt_scratch, a);
            let agrees = expected(alt, alt_cursor, input.len()) == c[4]
                && alt_cursor == want_cursor
                && alt_scratch == want_scratch;
            *count += usize::from(!agrees);
        }
        rows += 1;
    }
    println!("rows {rows}, rows refuting each alteration {refuted:?}");
    assert_eq!(rows, ROWS);
    assert!(
        refuted.iter().all(|&n| n > 0),
        "undetected alteration: {refuted:?}"
    );
}
