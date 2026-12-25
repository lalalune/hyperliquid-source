// MIT. Independent fee-history return projection with opaque staged bytes.
const TAG: u64 = 1 << 63;

fn finish(path: u8, flag: u8, count: u64) {
    let mut out = [255u8; 128];
    let mut state = [0, flag, 77];
    let mut release = None;
    if path == 2 {
        out[..8].copy_from_slice(&(TAG + 1).to_le_bytes());
        state[0] = 3;
    } else {
        let mut staged = std::array::from_fn::<_, 128, _>(|i| i as u8);
        state[2] = 0;
        if path == 0 {
            staged[..8].copy_from_slice(&TAG.to_le_bytes());
            if flag == 1 && count != 0 && count != TAG {
                release = Some((12345u64, count.wrapping_mul(8), 0u32));
            }
        }
        out = staged;
        state[0] = 1;
    }
    for b in state.iter().chain(&out) {
        print!("{b:02x}");
    }
    if let Some((ptr, size, extra)) = release {
        print!(" {ptr} {size} {extra}");
    }
    println!();
}

fn main() {
    for path in 0..3 {
        for flag in 0..=255 {
            for count in [0, 1, TAG - 1, TAG, TAG + 1, u64::MAX, 1 << 61] {
                finish(path, flag, count);
            }
        }
    }
}
