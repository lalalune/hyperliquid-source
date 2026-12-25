// MIT. Relink the registered Rust body from its twin's resolved destinations.
// The three local helper bindings are separate for each compilation site.
use std::{
    env, fs,
    io::{self, Write},
};

fn main() {
    let mut args = env::args().skip(1);
    let base: i64 = args.next().unwrap().parse().unwrap();
    let local = match base {
        0x16e71a0 => [0x16fc520, 0x16e5e90, 0x16e6ff0],
        0x475ccd0 => [0x4779700, 0x475ca40, 0x475cc80],
        0x4763890 => [0x4779700, 0x4763620, 0x4763840],
        _ => panic!("unknown site"),
    };
    let blob = fs::read(args.next().unwrap()).unwrap();
    let mut body = blob[4691..5060].to_vec();
    let mut count = 0;
    let mut end = 0;
    while let Some(field) = args.next() {
        let off: usize = field.parse().unwrap();
        let twin: i64 = args.next().unwrap().parse().unwrap();
        assert!(off >= end);
        end = off + 4;
        let dest = match twin {
            0x582c410 => local[0],
            0x4f2d5f0 => local[1],
            0x4f34480 => local[2],
            _ => twin,
        };
        let delta = i32::try_from(dest - base - end as i64).unwrap();
        body[off..end].copy_from_slice(&delta.to_le_bytes());
        count += 1;
    }
    assert_eq!(count, 21);
    io::stdout().write_all(&body).unwrap();
}
