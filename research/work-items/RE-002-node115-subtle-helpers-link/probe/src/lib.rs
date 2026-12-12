pub fn make_choices(input: u8) -> (subtle::Choice, subtle_ng::Choice) {
    (subtle::Choice::from(input), subtle_ng::Choice::from(input))
}
