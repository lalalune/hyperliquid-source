// MIT. Observable projection for the uncontended funding completion path.
use std::io::BufRead;

fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace();
        let state: u8 = args.next().unwrap().parse().unwrap();
        let worker: u64 = args.next().unwrap().parse().unwrap();
        let mut waiting: u8 = args.next().unwrap().parse().unwrap();
        let mut seq: u32 = args.next().unwrap().parse().unwrap();
        // The simulated syscall return does not participate in accounting.
        let _: u64 = args.next().unwrap().parse().unwrap();
        let mut count = (1u64 << 32) + (3 << 16) + 2;
        print!("{line} : ");
        if state == 2 {
            if worker >= 4 {
                println!("bounds {worker} 4");
                continue;
            }
            if waiting != 0 {
                waiting = 0;
                seq = seq.wrapping_add(1);
                count -= 1;
                print!("1 1 {seq} 1");
            } else {
                print!("1 0 0");
            }
        } else {
            // Return marker 2 denotes no call.
            print!("0 0 2");
        }
        println!(" {waiting} {seq} {count}");
    }
}
