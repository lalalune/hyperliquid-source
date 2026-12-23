use node115_hip3_disabled_state_codec::DisabledState;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let bytes: Vec<_> = (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect();
        match DisabledState::visit_bytes(&bytes) {
            Ok(state) => println!("ok:{:#x}", state.tagged_result_word()),
            Err(message) => {
                print!("err:");
                for byte in message.bytes() {
                    print!("{byte:02x}");
                }
                println!();
            }
        }
    }
}
