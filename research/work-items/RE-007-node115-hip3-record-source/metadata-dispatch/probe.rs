use node115_hip3_disabled_record::{Metadata, Mode};
fn main() {
    let sentinel = 1u64 << 63;
    let mut row = [0u8; 0xf2];
    row[0xd8] = 16;
    row[0xe4] = 16;
    row[0xd0..0xd8].copy_from_slice(&123456789u64.to_le_bytes());
    for b in [0, 1, u64::MAX] {
        for s in [0, sentinel, sentinel + 1, sentinel + 2] {
            for d in [0, 1, sentinel] {
                for (offset, value) in [(0x30, b), (0x90, s), (0x78, d)] {
                    row[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
                }
                let m = Metadata::from_native_prefix(&row).unwrap();
                let Metadata::Hip3 {
                    state,
                    backstop,
                    ss,
                    df,
                } = m
                else {
                    panic!()
                };
                for mode in [Mode::Array, Mode::Map] {
                    print!(
                        "{b} {s} {d} {mode:?} {} {} {} {} ",
                        backstop as u8, ss as u8, df as u8, state.n_reserve_deployments_used
                    );
                    for byte in m.header(mode) {
                        print!("{byte:02x}");
                    }
                    println!();
                }
            }
        }
    }
}
