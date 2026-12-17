// MIT. Independent error oracle; never invokes the captured ELF or its code.
use dispatch_address_errors_115::parser;
use rustc_hex::FromHexError;
#[derive(Debug, PartialEq)]
enum Value {
    Address([u8; 20]),
    Short,
    Boundary,
    Padding,
    Length,
    Character(char, usize),
}
fn observed(input: &str) -> Value {
    match parser(input) {
        Ok(a) => Value::Address(a),
        Err(e) => {
            if let Some(h) = e.downcast_ref::<FromHexError>() {
                return match h {
                    FromHexError::InvalidHexLength => Value::Length,
                    FromHexError::InvalidHexCharacter(c, i) => Value::Character(*c, *i),
                };
            }
            if let Some(s) = e.downcast_ref::<&'static str>() {
                assert_eq!(*s, "invalid Address");
                return Value::Boundary;
            }
            let s = e
                .downcast_ref::<String>()
                .expect("native error family must retain String");
            match s.as_str() {
                "string too short to be Address" => Value::Short,
                "leading characters of Address string must be '0'" => Value::Padding,
                _ => panic!("unexpected error {s}"),
            }
        }
    }
}
fn oracle(input: &str) -> Value {
    let body = if input.as_bytes().starts_with(b"0x") {
        &input[2..]
    } else {
        input
    };
    if body.len() < 40 {
        return Value::Short;
    }
    let cut = body.len() - 40;
    if !body.is_char_boundary(cut) {
        return Value::Boundary;
    }
    if body.as_bytes()[..cut].iter().any(|b| *b != 48) {
        return Value::Padding;
    }
    let mut tail = &body[cut..];
    if tail.as_bytes().starts_with(b"0x") {
        tail = &tail[2..];
    }
    let mut digits = Vec::new();
    for (index, ch) in tail.char_indices() {
        if matches!(ch, ' ' | '\t' | '\n' | '\r') {
            continue;
        }
        let v = match ch {
            '0'..='9' => ch as u8 - b'0',
            'a'..='f' => ch as u8 - b'a' + 10,
            'A'..='F' => ch as u8 - b'A' + 10,
            _ => return Value::Character(ch, index),
        };
        digits.push(v);
    }
    if digits.len() != 40 {
        return Value::Length;
    }
    let mut out = [0; 20];
    for (b, pair) in out.iter_mut().zip(digits.chunks_exact(2)) {
        *b = pair[0] * 16 + pair[1];
    }
    Value::Address(out)
}
fn main() {
    let mut count = 0usize;
    let mut families = [0usize; 6];
    let mut check = |s: &str| {
        let want = oracle(s);
        let got = observed(s);
        assert_eq!(got, want, "input {s:?}");
        families[match got {
            Value::Address(_) => 0,
            Value::Short => 1,
            Value::Boundary => 2,
            Value::Padding => 3,
            Value::Length => 4,
            Value::Character(..) => 5,
        }] += 1;
        count += 1;
    };
    for offset in [0, 18, 38] {
        for a in 0..128u8 {
            for b in 0..128u8 {
                let mut text = [b'0'; 40];
                text[offset] = a;
                text[offset + 1] = b;
                check(std::str::from_utf8(&text).unwrap());
            }
        }
    }
    // Error indices are relative to the final decoder input, not the original text.
    for prefix in ["", "0x", "00000", "0x00000"] {
        for offset in 0..40 {
            for c in [
                'g', '\0', 'é', '€', '🦀', ' ', '\t', '\n', '\r', '\u{b}', '\u{c}',
            ] {
                if offset + c.len_utf8() <= 40 {
                    check(&format!(
                        "{prefix}{}{c}{}",
                        "0".repeat(offset),
                        "0".repeat(40 - offset - c.len_utf8())
                    ));
                }
            }
        }
    }
    // Every UTF-8 split position, and boundary-error precedence over bad padding.
    for c in ['é', '€', '🦀'] {
        for n in 0..=43 {
            for lead in ["0", "g"] {
                check(&format!("{lead}{c}{}", "0".repeat(n)));
            }
        }
    }
    for n in 0..=44 {
        for prefix in ["", "0x", "0X", "0x0x"] {
            check(&format!("{prefix}{}", "0".repeat(n)));
        }
    }
    // A second prefix is consumed, making the 20-byte request exhaust early.
    assert_eq!(observed(&format!("0000x{}", "0".repeat(38))), Value::Length);
    assert_eq!(
        observed(&format!("0x000{}é", "0".repeat(38))),
        Value::Character('é', 38)
    );
    assert_eq!(
        observed(&format!(" \tg{}", "0".repeat(37))),
        Value::Character('g', 2)
    );
    assert!(families.iter().all(|n| *n > 0));
    println!(
        "{count} complete-value comparisons; address/short/boundary/padding/length/character={families:?}"
    );
}
