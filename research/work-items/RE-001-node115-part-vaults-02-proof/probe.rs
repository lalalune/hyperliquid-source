use node115_vault_create_context::{existing_guards::PreludeResult, write_creation_context};
use std::io::{self, Write};

fn main() {
    let mut out = io::stdout().lock();
    for selector in 0..=255u8 {
        let mut state = [0x55; 0xb9b];
        state[0xb9a] = selector;
        for (i, byte) in state[0x60..0x6c].iter_mut().enumerate() {
            *byte = selector.wrapping_add(i as u8);
        }
        let mut closure = std::array::from_fn(|i| (i as u8) ^ selector);
        closure[0x20..0x28].copy_from_slice(&(3 + u64::from(selector) % 48).to_le_bytes());
        closure[0x38..0x40].copy_from_slice(&(10 + u64::from(selector) % 241).to_le_bytes());
        let mut context = [0xcc; 0xb8];
        let handoff =
            write_creation_context(&mut context, [0xaa; 20], [0xbb; 20], &state, &closure);
        assert_eq!(handoff.prelude(), PreludeResult::ContinueToNextStage);
        out.write_all(&context).unwrap();
    }
}
