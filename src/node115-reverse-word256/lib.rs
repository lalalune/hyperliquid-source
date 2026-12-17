#![no_std]
//! Logical projection of the complete node #115 leaf at `0x4332f70`.
//!
//! This module models the observed byte transform and capacity return. It
//! does not claim the original state type, owner, protocol role, or ABI.

/// The observed unsigned capacity boundary is `0x3ff` inclusive.
pub const MAX_SLOT_INDEX: u64 = 1023;

fn full_status(count: u64) -> u64 {
    (count & !0xff) | 0x2d
}

/// Appends the next word and advances the source slice by 32 bytes on success.
///
/// Capacity rejection returns the same status as [`append_reversed_word`]
/// without requiring any readable source bytes. With available capacity,
/// `None` means the slice lacks a complete word and all state is unchanged.
/// This guards the safe API's input requirement. The leaf has no length check.
pub fn append_from_cursor(
    count: &mut u64,
    slots: &mut [[u8; 32]; 1024],
    cursor: &mut &[u8],
) -> Option<u64> {
    if *count > MAX_SLOT_INDEX {
        return Some(full_status(*count));
    }
    let (word, tail) = cursor.split_first_chunk::<32>()?;
    let status = append_reversed_word(count, slots, word);
    *cursor = tail;
    Some(status)
}

/// Reverses one 32-byte value into the next slot.
///
/// On success, increments `count`, writes the reversed bytes at that index,
/// and returns zero. If `count > MAX_SLOT_INDEX`, it leaves both inputs
/// unchanged and returns the observed RAX value: the original count with its
/// low byte replaced by `0x2d`.
///
/// The fixed array models the leaf's bounded slot region. As with the binary
/// evidence, this contract assumes valid, non-overlapping memory and no
/// concurrent mutation; safe Rust references enforce the aliasing condition.
pub fn append_reversed_word(
    count: &mut u64,
    slots: &mut [[u8; 32]; 1024],
    source: &[u8; 32],
) -> u64 {
    let index = *count;
    if index > MAX_SLOT_INDEX {
        return full_status(index);
    }

    *count = index + 1;
    let mut reversed = [0; 32];
    for (destination, input) in reversed.iter_mut().zip(source.iter().rev()) {
        *destination = *input;
    }
    slots[index as usize] = reversed;
    0
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    fn slots() -> [[u8; 32]; 1024] {
        [[0; 32]; 1024]
    }

    #[test]
    fn reverses_all_bytes_and_advances_count() {
        let source: [u8; 32] = core::array::from_fn(|i| i as u8);
        let mut output = slots();
        let mut count = 0;

        assert_eq!(append_reversed_word(&mut count, &mut output, &source), 0);
        assert_eq!(count, 1);
        assert_eq!(output[0], core::array::from_fn(|i| (31 - i) as u8));
        assert_eq!(output[1], [0; 32]);
    }

    #[test]
    fn accepts_last_slot() {
        let source = [0xa5; 32];
        let mut output = slots();
        let mut count = MAX_SLOT_INDEX;

        assert_eq!(append_reversed_word(&mut count, &mut output, &source), 0);
        assert_eq!(count, 1024);
        assert_eq!(output[1023], source);
    }

    #[test]
    fn rejects_count_above_boundary_without_writes() {
        let source = [0x5a; 32];
        let mut output = slots();
        let mut count = 1024;

        assert_eq!(
            append_reversed_word(&mut count, &mut output, &source),
            0x42d
        );
        assert_eq!(count, 1024);
        assert_eq!(output, slots());
    }

    #[test]
    fn failure_preserves_upper_rax_bits() {
        let mut output = slots();
        let mut count = 0x1234_5678_9abc_deff;

        assert_eq!(
            append_reversed_word(&mut count, &mut output, &[0; 32]),
            0x1234_5678_9abc_de2d
        );
        assert_eq!(count, 0x1234_5678_9abc_deff);
        assert_eq!(output, slots());
    }

    #[test]
    fn cursor_commits_two_words_then_stops_before_short_tail() {
        let input: [u8; 96] = core::array::from_fn(|i| i as u8);
        let mut cursor = &input[1..];
        let mut output = slots();
        let mut count = 1022;
        for step in 0..2 {
            assert_eq!(
                append_from_cursor(&mut count, &mut output, &mut cursor),
                Some(0)
            );
            assert_eq!(
                output[1022 + step],
                core::array::from_fn(|i| (32 + step * 32 - i) as u8)
            );
            assert_eq!(cursor, &input[33 + step * 32..]);
        }
        let before = output;
        assert_eq!(
            append_from_cursor(&mut count, &mut output, &mut cursor),
            Some(0x42d)
        );
        assert_eq!(count, 1024);
        assert_eq!(cursor, &input[65..]);
        count = 0;
        assert_eq!(
            append_from_cursor(&mut count, &mut output, &mut cursor),
            None
        );
        assert_eq!(count, 0);
        assert_eq!(output, before);
        assert_eq!(cursor, &input[65..]);
    }
}
