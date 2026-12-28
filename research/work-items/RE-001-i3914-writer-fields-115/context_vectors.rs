#![forbid(unsafe_code)]
#![allow(dead_code)]
include!("../context.rs");

fn main() {
    let boundary = [
        0,
        1,
        9,
        10,
        99,
        100,
        255,
        256,
        65535,
        65536,
        u32::MAX as u64,
        1 << 32,
        1 << 63,
        u64::MAX - 1,
        u64::MAX,
    ];
    let times = ["2000-02-29T01:02:03", "2024-12-31T23:59:59.123456789"];
    for i in 0..boundary.len() {
        let n = |j: usize| boundary[(i + j) % boundary.len()];
        for mode in 0..4 {
            let ctx = Context {
                hardfork_height: n(2),
                hardfork: Hardfork {
                    version: n(3),
                    round: Round(n(4)),
                },
                height: n(5),
                tx_index: (mode & 1 != 0).then_some(n(1)),
                round: Round(n(6)),
                time: Time(times[i % 2].parse().unwrap()),
                prev_time: Time(times[1 - i % 2].parse().unwrap()),
                next_oid: n(7),
                next_lid: n(8),
                next_twap_id: n(9),
                system_nonce: SystemNonce(n(10)),
                use_system_nonce: mode & 2 != 0,
                mac: n(11),
            };
            let text = serde_json::to_string_pretty(&ctx).unwrap();
            println!("{}", serde_json::to_string(&text).unwrap());
        }
    }
}
