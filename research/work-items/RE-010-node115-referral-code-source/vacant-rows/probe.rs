use referral::index::vacant::*;
fn main() {
    for n in 0..=100 {
        for quota in [0, 1, u64::MAX, 0x0102030405060708] {
            let user = core::array::from_fn(|i| (i + n) as u8);
            let args = Copies { key: 0x12345678, value: 0xfedcba98 };
            let pair = rows(user, &"a".repeat(n), quota, args).unwrap();
            for b in pair.referrer.into_iter().chain(pair.code) {
                print!("{b:02x}");
            }
            println!();
        }
    }
}
