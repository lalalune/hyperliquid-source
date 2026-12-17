use node115_fee_active_scaling::{scale_with_cleanup, Cleanup, Release};
use std::io::{self, BufRead};

fn show(args: Option<Release>) -> String {
    args.map_or_else(|| "-".into(), |r| format!("{:x}/{:x}", r.address, r.bytes))
}

fn main() {
    for row in io::stdin().lock().lines() {
        let row = row.unwrap();
        let mut raw = [0; 120];
        for (word, chunk) in row.split_whitespace().zip(raw.chunks_exact_mut(8)) {
            chunk.copy_from_slice(&word.parse::<u64>().unwrap().to_le_bytes());
        }
        let (obs, cleanup) = scale_with_cleanup(&raw, 0xa5);
        match cleanup {
            Cleanup::ScaleUnwind(r) => println!("{:?} {}", obs.exit, show(r)),
            Cleanup::Distribution {
                on_return,
                on_unwind,
            } => {
                println!("{:?} {} {}", obs.exit, show(on_return), show(on_unwind))
            }
        }
    }
}
