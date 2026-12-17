//! Lookup hash for the extra location table selected by AwsName (node #115 0x150a208).
//! The key is borrowed bytes and a u32 at +16. No UTF-8 or terminator is assumed.

fn fold(a: u64, b: u64) -> u64 {
    let product = u128::from(a) * u128::from(b);
    product as u64 ^ (product >> 64) as u64
}

pub fn location_hash(bytes: &[u8], field: u32) -> u64 {
    let mut a = 0x243f_6a88_85a3_08d3;
    let mut b = 0x1319_8a2e_0370_7344;
    let n = bytes.len();
    let word = |at| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    match n {
        0 => {}
        1..=3 => {
            a ^= u64::from(bytes[0]);
            b ^= u64::from(bytes[n / 2]) | (u64::from(bytes[n - 1]) << 8);
        }
        4..=7 => {
            a ^= u64::from(u32::from_le_bytes(bytes[..4].try_into().unwrap()));
            b ^= u64::from(u32::from_le_bytes(bytes[n - 4..].try_into().unwrap()));
        }
        8..=16 => {
            a ^= word(0);
            b ^= word(n - 8);
        }
        _ => {
            // A partial final block overlaps the last complete block.
            for i in (0..n - 16).step_by(16) {
                (a, b) = (b, fold(a ^ word(i), 0xa409_3822_299f_31d0 ^ word(i + 8)));
            }
            a ^= word(n - 16);
            b ^= word(n - 8);
        }
    }
    (fold(a, b) ^ n as u64)
        .wrapping_mul(0x1427_bb2d_3769_b199)
        .wrapping_add(u64::from(field))
        .wrapping_mul(0xf135_7aea_2e62_a9c5)
        .wrapping_add(0x1393_720a_3247_e767)
        .rotate_left(20)
}
