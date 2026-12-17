use node115_varint_size_state::count_u64;

/// First failed operation in the size path at #115 0x542cb90.
/// Word indices are zero-based in physical input order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoundSizeOverflow {
    Word(usize),
    Trailer,
}

/// Size the leading round word and the nested eight words plus one fixed byte.
/// Only the nine words affect the size. The trailer value is never inspected.
/// On error retain all prior writes, including a partially counted marker.
pub fn count_round_ref(
    round: u64,
    words: &[u64; 8],
    counter: &mut u64,
) -> Result<(), RoundSizeOverflow> {
    count_u64(round, counter).map_err(|_| RoundSizeOverflow::Word(0))?;
    for (index, &word) in words.iter().enumerate() {
        count_u64(word, counter).map_err(|_| RoundSizeOverflow::Word(index + 1))?;
    }
    *counter = counter.checked_add(1).ok_or(RoundSizeOverflow::Trailer)?;
    Ok(())
}
