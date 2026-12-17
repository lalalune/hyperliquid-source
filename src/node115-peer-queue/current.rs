//! Fields behind the state+0xe0 pointer. Callers supply exclusive access
//! to the five bytes at +0x58 only for the duration of each update.
use crate::selection::Key;

/// After the connection log returns, publish the current key in storage order.
pub fn publish(slot: &mut [u8; 5], current: Key) {
    slot[0] = 0;
    slot[1..].copy_from_slice(&current);
}

/// The continuation at 0x2cc62d1 overwrites only the tag.
pub fn clear(slot: &mut [u8; 5]) {
    slot[0] = 2;
}

/// After releasing the slot, read state+0x10e and use the local current
/// key, independent of the previous contents of the shared slot.
#[derive(Debug, PartialEq)]
pub enum Continuation {
    Key(Key),
    Delay(f64),
}

pub fn after_clear(mode: u8, current: Key) -> Continuation {
    if mode == 1 {
        Continuation::Key(current)
    } else {
        Continuation::Delay(5.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::draw::draw_with;

    #[test]
    fn drawn_key_replaces_old_payload_and_survives_tag_change() {
        let mut queue = [[1; 4], [9, 0, 255, 17]].into();
        let mut slot = [0xff; 5];
        publish(&mut slot, draw_with(&mut queue, |_| 0).unwrap());
        assert_eq!(slot, [0, 9, 0, 255, 17]);
        clear(&mut slot);
        assert_eq!(slot, [2, 9, 0, 255, 17]);
        publish(
            &mut slot,
            draw_with(&mut queue, |_| unreachable!()).unwrap(),
        );
        assert_eq!(slot, [0, 1, 1, 1, 1]);
    }

    #[test]
    fn local_key_only_for_exact_one() {
        for mode in 0..=255 {
            match after_clear(mode, [42; 4]) {
                Continuation::Key(k) => assert_eq!((mode, k), (1, [42; 4])),
                Continuation::Delay(d) => {
                    assert_ne!(mode, 1);
                    assert_eq!(d.to_bits(), 0x4014000000000000);
                }
            }
        }
    }
}
