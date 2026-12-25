use std::hash::Hasher;
use twox_hash::XxHash64;

fn main() {
    let mut cases = 0;
    for n in [0, 1, 7, 8, 30, 31, 32, 33, 63, 64, 65] {
        let payload: Vec<u8> = (0..n).map(|i| (37 * i + 11) as u8).collect();
        for tag in 0..=255u8 {
            let mut writer = XxHash64::with_seed(0);
            writer.write(&payload);
            writer.write(&[tag]);
            let mut tagged = payload.clone();
            tagged.push(tag);
            let reader = XxHash64::oneshot(0, &tagged) as u32;
            assert_eq!(writer.finish() as u32, reader);
            if n == 31 && tag == 255 {
                println!("twox-hash payload=31 tag=ff low32={reader:08x}");
            }
            cases += 1;
        }
    }
    println!("seed=0 split-vs-tagged cases={cases} PASS");
}
