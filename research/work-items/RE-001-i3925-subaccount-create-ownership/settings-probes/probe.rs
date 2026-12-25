// MIT. Independent model for maps with 64 buckets and mirrored controls.
use std::io::{self, Read, Write};
fn locate(data: &[u8], direct: bool) -> u8 {
    let count = data[0] as usize;
    let key = &data[2..22];
    let matches = |index: usize| {
        let pos = 150 + index * 256 + 232;
        &data[pos..pos + 20] == key
    };
    if direct && count <= 1 {
        return if count == 1 && matches(0) { 0 } else { 255 };
    }
    let mut first = data[1] as usize;
    for step in 1..=4 {
        let mut empty = false;
        for lane in 0..16 {
            let bucket = (first + lane) % 64;
            match data[22 + bucket] {
                255 => empty = true,
                53 => {
                    let index = data[86 + bucket] as usize;
                    if index >= count {
                        return 254;
                    }
                    if matches(index) {
                        return if direct { index as u8 } else { bucket as u8 };
                    }
                }
                _ => (),
            }
        }
        if empty {
            return 255;
        }
        first += 16 * step;
    }
    panic!("fixture lacks terminator")
}
fn main() {
    let mut data = [0; 150 + 4 * 256];
    let mut input = io::stdin().lock();
    while input.read_exact(&mut data).is_ok() {
        io::stdout()
            .write_all(&[locate(&data, true), locate(&data, false)])
            .unwrap();
    }
}
