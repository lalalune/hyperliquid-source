use node115_hip3_disabled_record::{Mode, write_sub_deployers};
use std::io::{self, Read};
fn main() {
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes).unwrap();
    for case in bytes.chunks_exact(32 + 23 * 32 + 26 * 384) {
        let mut schema = [0; 112];
        schema[80..].copy_from_slice(&case[..32]);
        for mode in [Mode::Array, Mode::Map] {
            let mut out = Vec::new();
            let ok = write_sub_deployers(
                &schema,
                &case[32..768],
                mode,
                |id| {
                    case[768..]
                        .chunks_exact(384)
                        .nth(usize::try_from(id).ok()?.checked_sub(1)?)
                },
                |s| out.extend_from_slice(s),
            );
            if ok.is_some() {
                for byte in out {
                    print!("{byte:02x}");
                }
            }
            println!();
        }
    }
}
