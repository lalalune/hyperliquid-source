//! RE-010 #3919. Preserve the RE-007 digest-pinned probe as a module.
#![forbid(unsafe_code)]

#[path = "../main.rs"]
mod qo;

use qo::{side_slots, Code, Ctx, Row};

#[inline(never)]
pub fn same_slot(row: &Row, ctx: &Ctx) -> Result<u64, Code> {
    // Select the first error by reference before copying its code (0x3c049b0).
    fn error(side: &Result<u64, Code>) -> Option<&Code> {
        match side {
            Err(code) => Some(code),
            Ok(_) => None,
        }
    }

    let pair = side_slots(row, ctx);
    if let Some(code) = error(&pair.0).or_else(|| error(&pair.1)) {
        return Err(*code);
    }
    let a = pair.0?;
    let b = pair.1?;
    if a == b {
        Ok(a)
    } else {
        Err(Code::Mismatch)
    }
}

fn main() {
    std::hint::black_box(side_slots as fn(&Row, &Ctx) -> (Result<u64, Code>, Result<u64, Code>));
    std::hint::black_box(same_slot as fn(&Row, &Ctx) -> Result<u64, Code>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use qo::{Slot, Token};
    fn row(x: u64, y: u64) -> Row {
        let mut rest = [0; 16];
        rest[3] = x;
        rest[7] = y;
        Row { wide: 0, rest }
    }
    fn ctx() -> Ctx {
        let tok = |pxs: Vec<u64>| Token {
            head: [0; 10],
            pxs,
            tail: [0; 30],
        };
        Ctx {
            slots: vec![
                Slot {
                    key: 0,
                    rest: [10, 0, 0],
                },
                Slot {
                    key: 0,
                    rest: [20, 0, 0],
                },
                Slot {
                    key: 0,
                    rest: [10, 0, 0],
                },
            ],
            tokens: vec![tok(vec![0]), tok(vec![1]), tok(vec![2]), tok(vec![])],
        }
    }
    #[test]
    fn same_slot_preserves_full_width_and_distinguishes_errors() {
        let mut c = ctx();
        c.slots[0].rest[0] = u64::MAX;
        c.slots[2].rest[0] = u64::MAX;
        assert_eq!(same_slot(&row(0, 2), &c), Ok(u64::MAX));
        c.slots[2].rest[0] ^= 1 << 63;
        assert_eq!(same_slot(&row(0, 2), &c), Err(Code::Mismatch));
        assert_eq!(Code::Mismatch as u8, 15);

        // A zero-length list and a two-element list both fail the singleton test.
        c.tokens[1].pxs.push(0);
        assert_eq!(Code::NoPx as u8, 0);
        for (left, right) in [(3, 0), (0, 3), (1, 0), (0, 1), (1, 3)] {
            assert_eq!(same_slot(&row(left, right), &c), Err(Code::NoPx));
        }
    }

    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn second_slot_is_checked_even_after_first_side_error() {
        let mut c = ctx();
        c.tokens[0].pxs[0] = c.slots.len() as u64;
        let _ = same_slot(&row(3, 0), &c);
    }
}
