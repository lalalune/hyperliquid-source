// Offline differential against the published iterator identified at the reader's GOT slot.
use address_text::parse_address20;
use rustc_hex::FromHexIter;

fn reference(input: &str) -> Option<[u8; 20]> {
    let body = input.strip_prefix("0x").unwrap_or(input);
    let limit = body.len().checked_sub(40)?;
    if !body.get(..limit)?.chars().all(|ch| ch == '0') {
        return None;
    }
    let suffix = body.get(limit..)?;
    let mut iter = FromHexIter::new(suffix.strip_prefix("0x").unwrap_or(suffix));
    let mut value = [0; 20];
    for slot in &mut value {
        *slot = iter.next()?.ok()?;
    }
    iter.next().is_none().then_some(value)
}

fn main() {
    let mut cases = 0;
    let mut accepted = 0;
    let mut check = |input: &str| {
        let expected = reference(input);
        assert_eq!(parse_address20(input).ok(), expected, "{input:?}");
        cases += 1;
        accepted += usize::from(expected.is_some());
    };
    for at in [0, 18, 38] {
        for a in 0..=127u8 {
            for b in 0..=127u8 {
                let mut body = [b'0'; 40];
                body[at..at + 2].copy_from_slice(&[a, b]);
                check(std::str::from_utf8(&body).unwrap());
            }
        }
    }
    let digits = "98c7a6b5D4E3F201".repeat(4);
    for form in ["", "0x", "0X", "0x0x"] {
        for fill in ["", "0", "00", "00001", "01000", " "] {
            for len in 0..=digits.len() {
                check(&format!("{form}{fill}{}", &digits[..len]));
            }
        }
    }
    for n in 0..=40 {
        let input = "a".repeat(n) + &"F".repeat(40 - n);
        for prefix in ["", "0x", "000", "0x000"] {
            check(&format!("{prefix}{input}"));
        }
    }
    println!(
        "{cases} comparisons, {accepted} accepted, {} rejected",
        cases - accepted
    );
}
