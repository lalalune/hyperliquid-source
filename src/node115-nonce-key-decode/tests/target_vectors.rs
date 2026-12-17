//! RE-010 #3914: node #115 target-run vectors for `decode_key`.
//!
//! Every expected result is an output of the original #115 bytes of the
//! fixed-width visitor 0x26fa2a0 and its hex decoder 0x2eabce0, run offline by
//! research/work-items/RE-010-node115-nonce-key-hex-target-vectors/verify.py.
//! Set `NONCE_KEY_TARGET_VECTORS` to another directory for that packet's
//! corrupted-vector controls.

use node115_nonce_key_decode::{decode_key, Error};
use std::path::PathBuf;

const TEMPLATE: &[u8; 40] = b"0123456789abcdefABCDEF0123456789abcdef01";

fn vectors() -> String {
    let dir = std::env::var_os("NONCE_KEY_TARGET_VECTORS")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../research/work-items/RE-010-node115-nonce-key-hex-target-vectors")
        });
    std::fs::read_to_string(dir.join("vectors.tsv")).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn input(spec: &str) -> Vec<u8> {
    if let Some(hex) = spec.strip_prefix("hex:") {
        return unhex(hex);
    }
    let f: Vec<&str> = spec.strip_prefix("tpl:").unwrap().split(':').collect();
    let mut data = TEMPLATE.to_vec();
    data[f[1].parse::<usize>().unwrap()] = u8::from_str_radix(f[2], 16).unwrap();
    if f[0] == "1" {
        data.splice(0..0, *b"0x");
    }
    data
}

/// Compare with the target text; the written count of a success is not modelled.
fn agrees(model: Result<[u8; 20], Error>, target: &str) -> bool {
    let f: Vec<&str> = target.split(':').collect();
    match (model, f[0]) {
        (Ok(bytes), "ok") => bytes[..] == unhex(f[1])[..],
        (Err(Error::Length { payload_bytes }), "len") => payload_bytes == f[1].parse().unwrap(),
        (Err(Error::InvalidByte { index, byte }), "byte") => {
            byte == u8::from_str_radix(f[1], 16).unwrap() && index == f[2].parse().unwrap()
        }
        _ => false,
    }
}

/// Plausible alternative rules, each of which the target rows must refute.
#[derive(Clone, Copy, Default)]
struct Alter {
    flush_final_nibble: bool,
    whitespace_resets_pair: bool,
    strip_uppercase_prefix: bool,
    reject_whitespace: bool,
}

fn altered(input: &[u8], a: Alter) -> Result<[u8; 20], Error> {
    let upper = a.strip_uppercase_prefix && input.starts_with(b"0X");
    let prefix = if input.starts_with(b"0x") || upper {
        2
    } else {
        0
    };
    let payload = &input[prefix..];
    if payload.len() != 40 {
        return Err(Error::Length {
            payload_bytes: payload.len(),
        });
    }
    let (mut out, mut n, mut high) = ([0u8; 20], 0, None);
    for (i, &b) in payload.iter().enumerate() {
        let v = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            b'\t' | b'\n' | b'\r' | b' ' if !a.reject_whitespace => {
                if a.whitespace_resets_pair {
                    high = None;
                }
                continue;
            }
            _ => {
                return Err(Error::InvalidByte {
                    index: prefix + i,
                    byte: b,
                })
            }
        };
        match high.take() {
            Some(h) => {
                out[n] = h << 4 | v;
                n += 1;
            }
            None => high = Some(v),
        }
    }
    if let (true, Some(h)) = (a.flush_final_nibble, high) {
        out[n] = h << 4;
    }
    Ok(out)
}

#[test]
fn decode_key_matches_target_0x26fa2a0() {
    let text = vectors();
    let alterations = [
        Alter {
            flush_final_nibble: true,
            ..Alter::default()
        },
        Alter {
            whitespace_resets_pair: true,
            ..Alter::default()
        },
        Alter {
            strip_uppercase_prefix: true,
            ..Alter::default()
        },
        Alter {
            reject_whitespace: true,
            ..Alter::default()
        },
    ];
    let (mut rows, mut refuted) = (0, [0usize; 4]);
    for line in text.lines().skip(1) {
        let (spec, target) = line.split_once('\t').unwrap();
        let data = input(spec);
        let model = decode_key(&data);
        assert!(
            agrees(model, target),
            "{spec}: model {model:x?}, target {target}"
        );
        assert_eq!(
            altered(&data, Alter::default()),
            model,
            "{spec}: reference rule"
        );
        for (count, a) in refuted.iter_mut().zip(alterations) {
            *count += usize::from(!agrees(altered(&data, a), target));
        }
        rows += 1;
    }
    println!("rows {rows}, rows refuting each alteration {refuted:?}");
    assert_eq!(rows, 3057);
    assert!(
        refuted.iter().all(|&n| n > 0),
        "undetected alteration: {refuted:?}"
    );
}
