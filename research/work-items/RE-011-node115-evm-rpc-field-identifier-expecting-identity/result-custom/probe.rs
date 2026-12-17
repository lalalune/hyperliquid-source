#![allow(dead_code)]
extern crate result;
use result::{decode, from_text};
fn main() {
    for mask in 0..8 {
        let original = from_text("capture at line 3 column 7");
        let ptr = &*original as *const _;
        let r = decode(
            if mask & 1 == 0 { Ok(42) } else { Err(original) },
            |v| {
                if mask & 2 == 0 {
                    Ok(*v)
                } else {
                    Err(from_text("bad success"))
                }
            },
            |v| {
                if mask & 4 == 0 {
                    Ok(*v + 1)
                } else {
                    Err(from_text("bad error"))
                }
            },
        );
        match mask {
            0 | 4 => assert_eq!(r.unwrap(), 42),
            2 => assert_eq!(r.unwrap(), 43),
            6 => {
                let e = r.unwrap_err();
                assert_eq!((e.line, e.column), (0, 0));
                println!("{}", e.text);
            }
            _ => {
                let e = r.unwrap_err();
                assert_eq!(&*e as *const _, ptr);
                assert_eq!((&*e.text, e.line, e.column), ("capture", 3, 7));
            }
        }
    }
    for (s, text, l, c) in [
        ("", "", 0, 0),
        ("λ at line 2 column 0", "λ", 2, 0),
        ("x at line 2 column 3!", "x at line 2 column 3!", 0, 0),
    ] {
        let input = String::from(s);
        let record = from_text(&input);
        if !text.is_empty() {
            assert_ne!(record.text.as_ptr(), input.as_ptr());
        }
        drop(input);
        assert_eq!((&*record.text, record.line, record.column), (text, l, c));
    }
}
