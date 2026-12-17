// SPDX-License-Identifier: MIT
// Independent decision model, not a scheduler or allocator replacement.
#[derive(Debug, PartialEq, Eq)]
enum State { Empty, Pair, Indirect }
fn state(word: u64) -> State {
    match word { 3 => State::Empty, 0..=2 | 4 => State::Pair, _ => State::Indirect }
}
// These predicates describe observed calls. They do not dereference raw data.
fn pair_release_requests(words: [u64; 8]) -> [bool; 2] {
    if state(words[0]) != State::Pair { return [false; 2]; }
    [words[0] as u32 != 2 && words[1] != 0,
     words[4] as u32 != 2 && words[5] != 0]
}
fn release_alignment_argument(size: u64, alignment: u64) -> Option<u32> {
    if size == 0 { return None; }
    Some(if alignment > size || alignment > 16 { alignment.trailing_zeros() } else { 0 })
}
#[test]
fn tag_boundaries() {
    assert_eq!((0..=6).map(state).collect::<Vec<_>>(), vec![State::Pair,State::Pair,State::Pair,State::Empty,State::Pair,State::Indirect,State::Indirect]);
    // Out-of-domain words are branch arithmetic controls, not valid Rust enum values.
    for n in [1u64 << 32, (1u64 << 32) + 2, u64::MAX] { assert_eq!(state(n),State::Indirect); }
}
#[test]
fn pair_ownership_widths_and_zero_lengths() {
    for tag in [0,1,2,3,4,5] {
        for len_a in [0,1,u64::MAX] { for len_b in [0,1,u64::MAX] {
            let words=[tag,len_a,0x1000,7,0,len_b,0x2000,9];
            assert_eq!(pair_release_requests(words),[matches!(tag,0|1|4)&&len_a!=0,matches!(tag,0..=2|4)&&len_b!=0]);
        }}
    }
    // The second tag comparison is a DWORD: a widened u64 comparison is wrong.
    assert_eq!(pair_release_requests([0,1,0,0,0x1_0000_0002,1,0,0]),[true,false]);
    assert_eq!(pair_release_requests([2,1,0,0,1,1,0,0]),[false,true]);
    assert_eq!(pair_release_requests([3,1,0,0,1,1,0,0]),[false,false]);
}
#[test]
fn allocator_argument_boundaries() {
    assert_eq!(release_alignment_argument(0,64),None);
    assert_eq!(release_alignment_argument(16,16),Some(0));
    assert_eq!(release_alignment_argument(15,16),Some(4));
    assert_eq!(release_alignment_argument(32,32),Some(5));
    assert_eq!(release_alignment_argument(64,32),Some(5));
    assert_eq!(release_alignment_argument(64,8),Some(0));
    // Synthetic arithmetic controls; real vtable alignment is assumed nonzero power-of-two.
    assert_eq!(release_alignment_argument(64,17),Some(0));
    assert_eq!(release_alignment_argument(1,0),Some(0));
}
