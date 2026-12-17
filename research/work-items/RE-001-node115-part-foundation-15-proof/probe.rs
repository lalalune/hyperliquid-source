use node115_checkpoint_clock_text::{ClockWords, ExpandedClockStep, advance_expanded_checkpoint};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut next = || fields.next().unwrap().parse::<u64>().unwrap();
        let clock = ClockWords {
            date_word: next().try_into().unwrap(),
            seconds: next().try_into().unwrap(),
            nanos: next().try_into().unwrap(),
        };
        let mut state = [0; 0x4e38];
        state[0x4d08..0x4d10].copy_from_slice(&next().to_le_bytes());
        state[0x4d10..0x4d18].copy_from_slice(&next().to_le_bytes());
        let ExpandedClockStep::Bucket { advanced } =
            advance_expanded_checkpoint(&mut state, clock, 0)
        else {
            panic!("unexpected exit")
        };
        let stored = u64::from_le_bytes(state[0x4d10..0x4d18].try_into().unwrap());
        println!("{} {}", stored, u8::from(advanced));
    }
}
