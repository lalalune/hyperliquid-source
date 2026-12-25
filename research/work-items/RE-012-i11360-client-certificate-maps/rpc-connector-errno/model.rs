use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().skip(1);
        let rc: i32 = fields.next().unwrap().parse().unwrap();
        let errno: u32 = fields.next().unwrap().parse().unwrap();
        if rc >= 0 {
            println!("- 0 37 register 37 3");
        } else if errno == 115 {
            println!("errno 0 37 register 37 3");
        } else {
            let error = (u64::from(errno) << 32) | 2;
            println!("errno,close37 1 {error} report 2 {error}");
        }
    }
}
