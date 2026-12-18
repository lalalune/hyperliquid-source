#![forbid(unsafe_code)]
#[repr(u8)]
#[derive(Clone,Copy)]
pub enum NameError { Length, Canonical, LowerCase }
#[inline(never)]
pub fn name_error_text(e: NameError) -> &'static str {
 match e {
 NameError::Length => "Perp DEX name must be between 2 and 4 characters long",
 NameError::Canonical => "cannot use canonical name",
 NameError::LowerCase => "Perp DEX name only accepts lower case characters",
 }
}

// A safe test boundary, not a claim that the target accepts arbitrary selectors.
pub fn checked_text(code: u8) -> Option<&'static str> {
    let kind = match code {
        0 => NameError::Length,
        1 => NameError::Canonical,
        2 => NameError::LowerCase,
        _ => return None,
    };
    Some(name_error_text(kind))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_selector_values() {
        for code in 0..=255u8 {
            let text = checked_text(code);
            if code < 3 {
                let s = text.unwrap();
                assert_eq!(s.len(), [53, 25, 48][code as usize]);
                assert!(s.is_ascii());
                assert!(!s.as_bytes().contains(&0));
            } else {
                assert_eq!(text, None);
            }
        }
    }
    #[test]
    fn stable_borrowed_text() {
        for code in 0..3 {
            let a = checked_text(code).unwrap();
            let b = checked_text(code).unwrap();
            assert_eq!(a.as_ptr(), b.as_ptr());
        }
    }
}
