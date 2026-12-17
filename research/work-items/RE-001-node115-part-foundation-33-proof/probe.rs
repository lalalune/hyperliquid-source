use node115_cpu_quota::{v1_parameter, v1_quota_stage};
use std::io::{self, BufRead};

fn main() {
    // A plus in the middle rules out a digit or another plus as a prefix.
    // No extra ASCII digit can leave a positive suffix probe at 7.
    for c in (0..=0x10ffff).filter_map(char::from_u32) {
        let left = v1_parameter(&format!("{c}+7")) == Some(7);
        let right = v1_parameter(&format!("+7{c}")) == Some(7);
        assert_eq!(left, right, "{c:?}");
        if left {
            println!("space {:x}", c as u32);
        }
    }
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (q, p) = line.split_once('|').unwrap();
        println!(
            "{:?} {:?} {:?}",
            v1_parameter(q),
            v1_parameter(p),
            v1_quota_stage(q, p).map(|s| s.rounded_quota)
        );
    }
}
