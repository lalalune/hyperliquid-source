#![allow(dead_code)]
#[path = "../../../../src/node115-evm-rpc-field-identifier-expecting/raw_custom.rs"]
mod custom;
#[path = "../../../../src/node115-evm-rpc-field-identifier-expecting/raw_position.rs"]
mod position;
use custom::{
    syntax::objects::{parse_detailed, Diagnostic, Fault},
    Custom,
};
use std::mem::{offset_of, size_of};

// Preserve the old in-place branch as a negative control.
fn previous(mut m: Box<Custom>, leaf: &Diagnostic) -> Box<Custom> {
    if m.line == 0 {
        m.line = leaf.line;
        m.column = leaf.column;
    }
    m
}

fn main() {
    assert_eq!(size_of::<position::Payload>(), 24);
    assert_eq!(
        (
            size_of::<Custom>(),
            offset_of!(Custom, line),
            offset_of!(Custom, column)
        ),
        (40, 24, 32)
    );
    let mut counts = [0; 2];
    for prefix in ["", "\n", "\r\n  ", "\t \n\n"] {
        for token in [
            "true",
            "false",
            "null",
            "[",
            "{",
            "-0",
            "-1",
            "1.5",
            "18446744073709551616",
        ] {
            let raw = format!("{{\"$serde_json::private::RawValue\":{prefix}{token}}}");
            let pos = parse_detailed(&raw).unwrap_err();
            assert!(matches!(pos.fault, Fault::ExpectedRaw(..)));
            assert_ne!(pos.line, 0);
            for line in [0, 1, usize::MAX] {
                for column in [0, 1, usize::MAX] {
                    for text in ["", "invalid type", "🦀"] {
                        let make = || {
                            Custom::from_rendered(format!("{text} at line {line} column {column}"))
                        };
                        let before = make();
                        let ptr = &*before as *const Custom as usize;
                        let old = previous(before, &pos);
                        assert_eq!(ptr, &*old as *const Custom as usize);
                        let record = make();
                        assert_eq!((record.line, record.column), (line, column));
                        let payload = record.text.as_ptr();
                        let addr = &*record as *const Custom as usize;
                        let fixed = position::repair(record, &pos);
                        let new_addr = &*fixed as *const Custom as usize;
                        assert_eq!(addr != new_addr, line == 0);
                        assert_eq!(fixed.text.as_ptr(), payload);
                        assert_eq!(fixed, old);
                        let again = position::repair(fixed, &pos);
                        assert_eq!(new_addr, &*again as *const Custom as usize);
                        assert_eq!(again, old);
                        counts[(line == 0) as usize] += 1;
                    }
                }
            }
        }
    }
    println!(
        "preserved {} replaced {} prior replacements 0",
        counts[0], counts[1]
    );
}
