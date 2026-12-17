use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut next = || fields.next().unwrap();
        match margin::margin(
            next().parse().unwrap(),
            next().parse().unwrap(),
            next().parse().unwrap(),
            next().parse().unwrap(),
        ) {
            None => println!("div0"),
            Some(m) => println!(
                "{} {} {} {:016x}",
                m.magnitude,
                m.selected,
                u8::from(m.diagnostic),
                m.display.to_bits()
            ),
        }
    }
}
