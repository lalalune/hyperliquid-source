// Independent derived Serialize is the reference for the outlined writer.
include!("../oracle.rs");

fn main() {
    expose();
    let nums = [
        0,
        127,
        128,
        255,
        256,
        65535,
        65536,
        u32::MAX as u64,
        1 << 32,
        u64::MAX,
    ];
    let bits = [Some(false), Some(true), None];
    for i in 0..144 {
        let change = Change {
            m: match i % 4 {
                0 => Some(Mode::E),
                1 => Some(Mode::A),
                2 => Some(Mode::D),
                _ => None,
            },
            n: (i & 4 == 0).then_some(nums[i / 8 % 10]),
            r: (i & 8 == 0).then(|| ["", "1.20", "a\n\t\"\\\0β"][i / 16 % 3].to_owned()),
            k: bits[i / 16 % 3],
            c: bits[i / 48 % 3],
        };
        let mut out = Vec::new();
        change_pretty(&change, &mut serde_json::Serializer::pretty(&mut out)).unwrap();
        assert_eq!(out, serde_json::to_vec_pretty(&change).unwrap());
        for byte in out {
            print!("{byte:02x}");
        }
        println!();
    }
}
