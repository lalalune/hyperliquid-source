#![forbid(unsafe_code)]
//! MIT. Token name check called by the node #115 SpotDeploy paths.
//! Names and the error layout are inferred. Only two result tags are observed.
use std::hint::black_box;

/// Size and alignment follow RE-010-node115-spot-token-spec.
/// `InvalidName` is stored as 0xfb and `Ok(())` as the 0x1a2 niche.
#[repr(u16)]
pub enum Error {
    Layout([u128; 6]) = 0,
    InvalidName = 0xfb,
    Last = 0x1a1,
}

/// One to six bytes of `A-Z`. The last may be `0-9` if the name is longer than one byte.
/// The node loads the pointer at +8 and the length at +16, so this borrows a `String`.
#[allow(clippy::ptr_arg)]
#[inline(never)]
pub fn check_name(name: &String) -> Result<(), Error> {
    let name: &str = name;
    if name.is_empty() || name.len() > 6 {
        return Err(Error::InvalidName);
    }
    let valid = name.chars().enumerate().all(|(index, ch)| {
        if name.len() > 1 {
            // Code generation constraint, not recovered source. The length guard above makes
            // `plain` unreachable as a result. Computing it here keeps an ordinary increment
            // in this block until LLVM shares it with the counter update in `Enumerate`.
            let plain = index.wrapping_add(1);
            let next = if name.len() > 6 {
                plain
            } else {
                index.saturating_add(1)
            };
            if next == name.len() {
                ch.is_ascii_uppercase() || ch.is_ascii_digit()
            } else {
                ch.is_ascii_uppercase()
            }
        } else {
            ch.is_ascii_uppercase()
        }
    });
    if valid {
        Ok(())
    } else {
        Err(Error::InvalidName)
    }
}

fn main() {
    // The node reaches this function through a GOT slot, so keep its address taken.
    let check: fn(&String) -> Result<(), Error> = black_box(check_name);
    let _ = black_box(check(&black_box(String::new())));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(name: &str) -> bool {
        match check_name(&name.to_string()) {
            Ok(()) => true,
            Err(Error::InvalidName) => false,
            Err(_) => panic!("unexpected error"),
        }
    }

    /// The same rule written over bytes, without char decoding or a counter.
    #[allow(clippy::manual_is_ascii_check)]
    fn rule(name: &[u8]) -> bool {
        let Some((last, head)) = name.split_last() else {
            return false;
        };
        name.len() <= 6
            && head.iter().all(|b| matches!(b, b'A'..=b'Z'))
            && (matches!(last, b'A'..=b'Z') || (!head.is_empty() && matches!(last, b'0'..=b'9')))
    }

    #[test]
    fn layout() {
        assert_eq!(std::mem::size_of::<Result<(), Error>>(), 112);
        assert_eq!(std::mem::align_of::<Result<(), Error>>(), 16);
    }

    #[test]
    fn length_bounds() {
        assert!(!ok(""));
        for n in 1..=6 {
            assert!(ok(&"A".repeat(n)));
        }
        for n in 7..=40 {
            assert!(!ok(&"A".repeat(n)));
        }
    }

    #[test]
    fn digit_only_in_last_position() {
        assert!(!ok("1"));
        for n in 2..=6 {
            for at in 0..n {
                let mut name = vec![b'Z'; n];
                name[at] = b'9';
                assert_eq!(ok(std::str::from_utf8(&name).unwrap()), at == n - 1);
            }
        }
    }

    #[test]
    fn exhaustive_ascii_up_to_three() {
        for a in 0..128u8 {
            assert_eq!(ok(&(a as char).to_string()), rule(&[a]));
            for b in 0..128u8 {
                let two = [a, b];
                assert_eq!(ok(std::str::from_utf8(&two).unwrap()), rule(&two));
                for c in 0..128u8 {
                    let three = [a, b, c];
                    assert_eq!(ok(std::str::from_utf8(&three).unwrap()), rule(&three));
                }
            }
        }
    }

    #[test]
    fn every_byte_at_every_position() {
        for n in 1..=7 {
            for at in 0..n {
                for b in 0..128u8 {
                    let mut name = vec![b'Q'; n];
                    name[at] = b;
                    assert_eq!(ok(std::str::from_utf8(&name).unwrap()), rule(&name));
                }
            }
        }
    }

    #[test]
    fn multibyte_names_are_rejected() {
        // Two, three and four byte encodings, including fullwidth letters and digits.
        for ch in [
            '\u{80}',
            'É',
            '\u{7ff}',
            '\u{800}',
            'Ａ',
            '１',
            '\u{ffff}',
            '\u{10000}',
            '\u{10ffff}',
        ] {
            for name in [
                ch.to_string(),
                format!("A{ch}"),
                format!("{ch}A"),
                format!("AA{ch}"),
            ] {
                assert!(!ok(&name), "{name:?}");
            }
        }
    }
}
