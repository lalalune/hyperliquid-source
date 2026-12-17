//! Matching tag 95 in #115's tracker, through the first cleanup handoff.
//! Record payloads start at +8. The image uses the offset convention of
//! tag95_records. No target memory is freed or dereferenced.

use super::{tag95, tag95_headers, tag95_records};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Continue at 0x53786c0. This is only a local match.
    Continue,
    /// Mismatch, no further cleanup call.
    Skip,
    /// Mismatch, tail call via 0x64df4a0 with third argument zero.
    Release { base: u64, bytes: u64 },
    /// Mismatch, call 0x51dcbd0 until its first output word is zero.
    /// Unwritten stack words are represented by None.
    Drain([Option<u64>; 9]),
}

fn mismatch(right: &[u8; 32]) -> Action {
    let [capacity, base, height, count] =
        core::array::from_fn(|i| u64::from_le_bytes(right[i * 8..][..8].try_into().unwrap()));
    const HIGH: u64 = 1 << 63;
    if capacity == HIGH {
        let mut state = [None; 9];
        let present = base != 0;
        state[0] = Some(u64::from(present));
        state[4] = state[0];
        state[8] = Some(if present { count } else { 0 });
        if present {
            state[1..4].copy_from_slice(&[Some(0), Some(base), Some(height)]);
            state[5..8].copy_from_slice(&[Some(0), Some(base), Some(height)]);
        }
        Action::Drain(state)
    } else if capacity == 0 || capacity > HIGH {
        Action::Skip
    } else {
        Action::Release {
            base,
            bytes: capacity << 5,
        }
    }
}

/// Project the tracker edge for two records already dispatched as tag 95.
/// R11 does not affect the comparison because kind 2 ignores word 8.
/// Propagate offline image errors and target fault sites before cleanup.
pub fn decide(
    image: &[u8],
    left: &[u8; 32],
    right: &[u8; 32],
) -> Result<Action, tag95_records::Fault> {
    let mut fault = None;
    let matched = tag95::equal(left, right, |a, b| {
        tag95_headers::equal(a, b, 0, |x, y| match tag95_records::equal(image, x, y) {
            Ok(result) => result,
            Err(error) => {
                fault = Some(error);
                false
            }
        })
    });
    match fault {
        Some(error) => Err(error),
        None if matched => Ok(Action::Continue),
        None => Ok(mismatch(right)),
    }
}

/// Follow the tag 95 decision through the right-side cleanup loop.
/// True reaches the local match continuation. On mismatch report every
/// release in order, with implicit third argument zero. Never free memory.
pub fn compare_and_cleanup(
    image: &[u8],
    left: &[u8; 32],
    right: &[u8; 32],
    release: &mut dyn FnMut(u64, u64),
) -> Result<bool, tag95_records::Fault> {
    match decide(image, left, right)? {
        Action::Continue => return Ok(true),
        Action::Skip => {}
        Action::Release { base, bytes } => release(base, bytes),
        Action::Drain(words) => {
            // For an absent root the kind and count are both zero, so
            // the uninitialized slots cannot influence any release.
            let mut state = words.map(Option::unwrap_or_default);
            let mut output = [0; 3];
            // Stop inconsistent cyclic images even across step boundaries.
            for _ in 0..=image.len() {
                super::tag95_drain::step(image, &mut state, &mut output, release)?;
                if output[0] == 0 {
                    return Ok(false);
                }
            }
            return Err(tag95_records::Fault::Bounds);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(words: [u64; 4]) -> [u8; 32] {
        words
            .map(u64::to_le_bytes)
            .as_flattened()
            .try_into()
            .unwrap()
    }

    #[test]
    fn local_match_and_right_cleanup() {
        let a = header([2, 32, 1, 1]);
        let b = header([1 << 63, 128, 0, 1]);
        let mut image = [0; 512];
        image[128 + 318] = 1;
        assert_eq!(decide(&image, &a, &b), Ok(Action::Continue));
        image[64 + 31] = 1;
        assert_eq!(
            decide(&image, &b, &a),
            Ok(Action::Release {
                base: 32,
                bytes: 64
            })
        );
        assert_eq!(
            decide(&image, &a, &b),
            Ok(Action::Drain([1, 0, 128, 0, 1, 0, 128, 0, 1].map(Some)))
        );
        image[128 + 318] = 0;
        assert_eq!(
            decide(&image, &a, &b),
            Err(tag95_records::Fault::Call(0x4e56669))
        );
    }

    #[test]
    fn count_guard_precedes_image_reads() {
        let a = header([3, 100, 0, 1]);
        let b = header([1 << 63, 0, 99, 2]);
        assert_eq!(
            decide(&[], &a, &b),
            Ok(Action::Drain([
                Some(0),
                None,
                None,
                None,
                Some(0),
                None,
                None,
                None,
                Some(0)
            ]))
        );
        assert_eq!(decide(&[], &a, &a), Err(tag95_records::Fault::Bounds));
    }
}
