#[path = "../round_ref.rs"]
mod round_ref;
use round_ref::{count_round_ref, RoundSizeOverflow::*};

#[test]
fn nested_marker_and_trailer_are_distinct_stops() {
    let mut words = [0; 8];
    words[7] = 1 << 32;
    // Eight single bytes precede the last marker and its eight-byte payload.
    for (space, route, left) in [
        (8, Err(Word(8)), 0),
        (16, Err(Word(8)), 7),
        (17, Err(Trailer), 0),
        (18, Ok(()), 0),
    ] {
        let mut count = u64::MAX - space;
        assert_eq!(count_round_ref(250, &words, &mut count), route);
        assert_eq!(count, u64::MAX - left);
    }
}
