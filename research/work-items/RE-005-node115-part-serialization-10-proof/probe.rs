use node115_checked_read32_projection::{ByteEffect, wrapped_read32};

fn main() {
    let input: [u8; 65] = core::array::from_fn(|i| (i * 3 + 7) as u8);
    for mode in [0, 1, 257, u32::MAX] {
        for (count, limit) in [
            (0, 31),
            (0, 32),
            (u64::MAX - 32, u64::MAX),
            (u64::MAX - 31, u64::MAX),
        ] {
            for n in 0..=input.len() {
                let (state, out) = wrapped_read32(&input[..n], mode, count, limit);
                print!(
                    "{mode} {count} {limit} {n} {} {} {} ",
                    state.pointer_offset, state.remaining, state.count
                );
                for byte in out {
                    match byte {
                        ByteEffect::Known(value) => print!("{value:02x}"),
                        ByteEffect::Untouched => print!("--"),
                        ByteEffect::UnspecifiedCopy => print!("??"),
                    }
                }
                println!();
            }
        }
    }
}
