//! Equal raw tag 55 in the #115 tracker. Inputs are initialized logical
//! fields, with no layout or validity claim for arbitrary discriminants.

#[derive(Clone, Copy, Debug)]
pub struct Payload<'a> {
    /// Record +8. Only the low byte participates on the stack side.
    pub marker: u32,
    /// +16. Supply a dummy value for an absent field.
    pub value: u64,
    /// +32 pointer and +40 byte count.
    pub bytes: &'a [u8],
    /// +48 through +67.
    pub tail: [u8; 20],
}

/// Keep operand order. The candidate lives at R13 and the query at RSP+8.
/// True reaches the next comparison at 0x53786c0.
pub fn tag55(candidate: &Payload<'_>, query: &Payload<'_>) -> bool {
    candidate.bytes == query.bytes
        && match (candidate.marker == 1, query.marker as u8 != 0) {
            (false, false) => true,
            (true, true) => candidate.value == query.value,
            _ => false,
        }
        && candidate.tail == query.tail
}

#[cfg(test)]
mod tests {
    use super::{Payload, tag55};

    #[test]
    fn absent_skips_value_only() {
        let a = Payload {
            marker: 0,
            value: 7,
            bytes: b"\0a",
            tail: [3; 20],
        };
        let mut b = Payload { value: 8, ..a };
        assert!(tag55(&a, &b));
        b.tail[19] ^= 1;
        assert!(!tag55(&a, &b));
        assert!(!tag55(&a, &Payload { bytes: b"\0", ..a }));
    }

    #[test]
    fn marker_width_and_direction() {
        let a = Payload {
            marker: 1,
            value: 0,
            bytes: b"",
            tail: [0; 20],
        };
        let b = Payload { marker: 257, ..a };
        assert!(tag55(&a, &b));
        assert!(!tag55(&b, &a));
        assert!(!tag55(
            &a,
            &Payload {
                value: 1 << 63,
                ..a
            }
        ));
    }
}
