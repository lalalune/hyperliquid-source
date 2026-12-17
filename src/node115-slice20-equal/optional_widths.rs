//! Optional scalar comparisons in two #115 tracker arms. Supply initialized
//! logical fields for equal tags, with the R13 candidate first.

#[derive(Debug, Clone, Copy)]
pub struct Field<T> {
    /// Record offset 8. Only the low byte is tested in the stack query.
    pub marker: u32,
    /// Supply an arbitrary initialized value if absent.
    pub value: T,
}

impl<T: Eq> Field<T> {
    fn matches(&self, query: &Self) -> bool {
        let present = query.marker as u8 != 0;
        if self.marker == 1 {
            present && self.value == query.value
        } else {
            !present
        }
    }
}

/// Compare the 20 bytes at +16 before the optional dword at +12.
pub fn tag46(a: &(Field<u32>, [u8; 20]), b: &(Field<u32>, [u8; 20])) -> bool {
    a.1 == b.1 && a.0.matches(&b.0)
}

/// Compare bytes (pointer +32, count +40) before the optional qword at +16.
pub fn tag72(a: &(Field<u64>, &[u8]), b: &(Field<u64>, &[u8])) -> bool {
    a.1 == b.1 && a.0.matches(&b.0)
}

#[cfg(test)]
mod tests {
    use super::{Field, tag46, tag72};

    #[test]
    fn fixed_bytes_still_matter_when_absent() {
        let a = (
            Field {
                marker: 0,
                value: 1,
            },
            [0; 20],
        );
        let mut b = a;
        b.0.value = u32::MAX;
        assert!(tag46(&a, &b));
        b.1[19] = 1;
        assert!(!tag46(&a, &b));
        b.1[19] = 0;
        b.0.marker = 1;
        assert!(!tag46(&a, &b));
    }

    #[test]
    fn upper_half_participates_in_qword() {
        let a = (
            Field {
                marker: 1,
                value: 1,
            },
            b"".as_slice(),
        );
        let mut b = a;
        b.0.value |= 1 << 32;
        assert!(!tag72(&a, &b));
        b.0.value = 1;
        assert!(tag72(&a, &b));
        b.1 = &[0];
        assert!(!tag72(&a, &b));
    }
}
