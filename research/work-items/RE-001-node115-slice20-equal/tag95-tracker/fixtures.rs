use node115_slice20_equal::{
    tag95_records::Fault,
    tag95_tracker::{Action, decide},
};
use std::io::{Read, Write};

fn main() {
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    let mut n = [0; 8];
    while input.read_exact(&mut n).is_ok() {
        let mut left = [0; 32];
        let mut right = left;
        let mut image = vec![0; u64::from_le_bytes(n) as usize];
        input.read_exact(&mut left).unwrap();
        input.read_exact(&mut right).unwrap();
        input.read_exact(&mut image).unwrap();
        let mut words = [0u64; 11];
        match decide(&image, &left, &right) {
            Ok(Action::Continue) => words[0] = 0x53786c0,
            Ok(Action::Skip) => words[0] = 0x53dc16a,
            Ok(Action::Release { base, bytes }) => {
                words[..4].copy_from_slice(&[0x635de30, base, bytes, 0]);
            }
            Ok(Action::Drain(state)) => {
                words[0] = 0x51dcbd0;
                for (i, word) in state.into_iter().enumerate() {
                    if let Some(value) = word {
                        words[1] |= 1 << i;
                        words[2 + i] = value;
                    }
                }
            }
            Err(Fault::Call(site)) => words[0] = site,
            Err(Fault::Bounds) => panic!(),
        }
        output
            .write_all(words.map(u64::to_le_bytes).as_flattened())
            .unwrap();
    }
}
