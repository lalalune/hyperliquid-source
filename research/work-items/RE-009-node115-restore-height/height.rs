#![forbid(unsafe_code)]
use std::hint::black_box;

#[inline(never)]
fn decimal(height: u64, buffer: &mut itoa::Buffer) -> &str {
    buffer.format(height)
}

static HEIGHT_FILE: &str = "cp_checkpoint_height";

#[inline(never)]
fn restore_paths(live: String, selected: &str, height: u64) -> [String; 4] {
    let outer = format!("{live}/checkpoint");
    let dir = format!("{outer}/{height}");
    [
        format!("{selected}/lt_hashes.json"),
        format!("{dir}/lt_hashes.json"),
        format!("{live}/{HEIGHT_FILE}"),
        format!("{selected}/EvmState"),
    ]
}

fn main() {
    assert_eq!(
        restore_paths(black_box("live".into()), black_box("old"), black_box(37)),
        [
            "old/lt_hashes.json",
            "live/checkpoint/37/lt_hashes.json",
            "live/cp_checkpoint_height",
            "old/EvmState",
        ]
    );
    let mut heights = vec![0, u64::MAX, 1 << 63];
    for exponent in 0..=19 {
        let power = 10u64.pow(exponent);
        heights.extend([power - 1, power, power + 1]);
    }
    heights.extend(0..=10000);
    for height in heights {
        let mut buffer = itoa::Buffer::new();
        let digits = decimal(black_box(height), &mut buffer);
        assert_eq!(digits.as_bytes(), height.to_string().as_bytes());
        println!("{height} {digits}");
    }
}
