//! Owning form of the #115 fee distribution conversion at 0x46a6860.
//! Rust layout is compiler-specific. Only initialized payloads are observable.

pub type Address = [u8; 20];

#[derive(Debug, PartialEq, Eq)]
pub struct Amount(pub u64);
#[derive(Debug, PartialEq, Eq)]
pub struct Scaled(pub u64);

pub struct Share {
    pub numerator: u64,
    pub recipient: Address,
}

pub struct Primary<T> {
    pub total: T,
    pub recipient: Address,
}

pub struct Secondary<T> {
    pub rows: Vec<Share>,
    pub total: T,
    pub recipient: Address,
}

pub struct Distribution<T> {
    pub gross: T,
    pub rebate: T,
    pub primary: Option<Primary<T>>,
    pub secondary: Option<Secondary<T>>,
    pub protocol: T,
}

/// Consume the unscaled distribution and move the split list without cloning.
///
/// # Panics
/// Panics on the first active amount above `u64::MAX / 100`, including in
/// callers built with implicit overflow checks disabled.
pub fn scale_x100(row: Distribution<Amount>) -> Distribution<Scaled> {
    let Distribution {
        primary,
        secondary,
        gross,
        rebate,
        protocol,
    } = row;
    let scale = |x: Amount| Scaled(x.0.checked_mul(100).unwrap());
    Distribution {
        gross: scale(gross),
        rebate: scale(rebate),
        primary: primary.map(|s| Primary {
            total: scale(s.total),
            recipient: s.recipient,
        }),
        secondary: secondary.map(|s| Secondary {
            rows: s.rows,
            total: scale(s.total),
            recipient: s.recipient,
        }),
        protocol: scale(protocol),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    const LIMIT: u64 = u64::MAX / 100;

    fn sample([gross, rebate, first, second, protocol]: [u64; 5]) -> Distribution<Amount> {
        Distribution {
            gross: Amount(gross),
            rebate: Amount(rebate),
            primary: Some(Primary {
                total: Amount(first),
                recipient: [1; 20],
            }),
            secondary: Some(Secondary {
                rows: vec![Share {
                    numerator: 7,
                    recipient: [3; 20],
                }],
                total: Amount(second),
                recipient: [2; 20],
            }),
            protocol: Amount(protocol),
        }
    }

    #[test]
    fn word_offsets_and_drop_stride() {
        type Row = Distribution<Amount>;
        assert_eq!(size_of::<Row>(), 0x78);
        assert_eq!(size_of::<Distribution<Scaled>>(), 0x78);
        assert_eq!(size_of::<Share>(), 0x20);
        assert_eq!(offset_of!(Row, primary), 0);
        assert_eq!(offset_of!(Row, secondary), 0x28);
        assert_eq!(offset_of!(Secondary<Amount>, total), 0x18);
        assert_eq!(offset_of!(Row, gross), 0x60);
        assert_eq!(offset_of!(Row, rebate), 0x68);
        assert_eq!(offset_of!(Row, protocol), 0x70);
    }

    #[test]
    fn carries_split_allocation_through_each_active_combination() {
        for mask in 0..4 {
            let mut input = sample([0, 1, 2, 3, LIMIT]);
            let rows = input.secondary.as_ref().unwrap().rows.as_ptr();
            if mask & 1 == 0 {
                input.primary = None;
            }
            if mask & 2 == 0 {
                input.secondary = None;
            }
            let scaled = scale_x100(input);
            assert_eq!(scaled.gross, Scaled(0));
            assert_eq!(scaled.rebate, Scaled(100));
            assert_eq!(scaled.protocol, Scaled(u64::MAX - 15));
            assert_eq!(
                scaled.primary.map(|p| (p.total, p.recipient)),
                (mask & 1 != 0).then_some((Scaled(200), [1; 20]))
            );
            assert_eq!(scaled.secondary.is_some(), mask & 2 != 0);
            if let Some(s) = scaled.secondary {
                assert_eq!((s.total, s.recipient), (Scaled(300), [2; 20]));
                assert_eq!(s.rows.as_ptr(), rows);
                assert_eq!(s.rows.len(), 1);
                assert_eq!((s.rows[0].numerator, s.rows[0].recipient), (7, [3; 20]));
            }
        }
    }

    #[test]
    fn each_active_word_has_the_same_checked_boundary() {
        scale_x100(sample([LIMIT; 5]));
        for i in 0..5 {
            let mut amounts = [LIMIT; 5];
            amounts[i] += 1;
            let panic = std::panic::catch_unwind(|| scale_x100(sample(amounts)))
                .err()
                .unwrap();
            assert_eq!(
                panic.downcast_ref::<&str>().copied(),
                Some("called `Option::unwrap()` on a `None` value")
            );
        }
    }
}
