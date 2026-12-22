// First poll after resolving a valid nondecreasing range, with empty filter sets.
use std::sync::atomic::{AtomicU8, Ordering};

fn touch(lock: &AtomicU8) -> [u8; 3] {
    let before = lock
        .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .expect("uncontended fixture");
    let held = lock.load(Ordering::Relaxed);
    lock.compare_exchange(1, 0, Ordering::Release, Ordering::Relaxed)
        .expect("no waiters");
    [before, held, lock.load(Ordering::Relaxed)]
}

fn main() {
    let mut args = std::env::args().skip(1);
    let span: u64 = args.next().unwrap().parse().unwrap();
    let permit = args.next().unwrap();
    if span > 1000 {
        println!("None - None 0 -32602/query exceeds max block range 1000");
        return;
    }
    if span >= 10 {
        let [a, b, c] = touch(&AtomicU8::new(0));
        print!("{} {a}{b}{c} 0 ", span / 5 - 1);
    } else {
        print!("None - None ");
    }
    if span < 5 {
        println!("0 scan");
        return;
    }
    println!(
        "1 {}",
        match permit.as_str() {
            "pending" => "permit-pending",
            "acquired" => "scan",
            "rejected" => "-32005/rate limited",
            _ => panic!("invalid permit"),
        }
    );
}
