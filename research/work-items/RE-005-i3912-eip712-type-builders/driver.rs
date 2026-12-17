// RE-005 / #3912 driver: prints every type hash of typed.rs. MIT licensed.
use typed::ALL;
fn main() {
    let mut acc = 0u8;
    for (a, f) in ALL {
        let h = std::hint::black_box(f)().unwrap();
        println!("{} {}", a, h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
        acc ^= h[0];
    }
    std::hint::black_box(acc);
}
