//! Consensus log formatting at #115 ELF VA 0x4ec7ff0.

/// Abbreviate long `0x` values without splitting a UTF-8 scalar.
/// The threshold and both budgets count bytes. No hex validation occurs.
pub fn abbreviate(value: String) -> String {
    if value.len() < 21 || !value.starts_with("0x") {
        value
    } else {
        // Count back from byte six only while inside a scalar. Index
        // zero is a boundary, so each skipped index has a predecessor.
        let front = (0..=6)
            .rev()
            .take_while(|&n| !value.is_char_boundary(n))
            .last()
            .map_or(6, |n| n - 1);
        let mut start = value.len() - 4;
        while !value.is_char_boundary(start) {
            start += 1;
        }
        format!("{}..{}", &value[..front], &value[start..])
    }
}

#[cfg(test)]
mod tests {
    use super::abbreviate;

    #[test]
    fn bypass_preserves_allocation() {
        for text in ["", "0x", "0x123456789012345678", "0X1234567890123456789"] {
            let value = text.to_owned();
            let original = value.as_ptr();
            let result = abbreviate(value);
            assert_eq!(result, text);
            assert_eq!(result.as_ptr(), original);
        }
    }

    #[test]
    fn exact_threshold_and_non_hex_content() {
        assert_eq!(abbreviate("0x1234567890123456789".into()), "0x1234..6789");
        assert_eq!(abbreviate("0x!@#$abcdefghijklm尾!".into()), "0x!@#$..尾!");
    }

    #[test]
    fn byte_budgets_respect_all_scalar_widths() {
        for first in ["x", "é", "尾", "🦀"] {
            for last in ["x", "é", "尾", "🦀"] {
                for left in 0..=4 {
                    for right in 0..=4 {
                        let s = format!(
                            "0x{}{first}abcdefghijklmnopq{last}{}",
                            "a".repeat(left),
                            "b".repeat(right)
                        );
                        let prefix: String = s
                            .char_indices()
                            .take_while(|(i, c)| i + c.len_utf8() <= 6)
                            .map(|(_, c)| c)
                            .collect();
                        let suffix: String = s
                            .char_indices()
                            .filter(|(i, _)| *i >= s.len() - 4)
                            .map(|(_, c)| c)
                            .collect();
                        assert_eq!(abbreviate(s), format!("{prefix}..{suffix}"));
                    }
                }
            }
        }
    }
}
