use node115_staking_projection::profile_build::visit_releases;
use std::io::{self, Read};
fn main() {
    let mut header = [0; 24];
    let mut arena = [0; 12288];
    let mut input = io::stdin().lock();
    while input.read_exact(&mut header).is_ok() {
        input.read_exact(&mut arena).unwrap();
        let result = visit_releases(&header, &arena, 0x600010000, |address, size| {
            print!(" {address:x}/{size}");
        });
        println!(" {}", if result.is_some() { "ok" } else { "invalid" });
    }
}
