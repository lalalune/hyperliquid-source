use ring::consume::Threshold;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|x| x.parse::<u64>().unwrap());
        let mut context = [0; 12];
        for part in context.chunks_exact_mut(4) {
            part.copy_from_slice(&(fields.next().unwrap() as u32).to_le_bytes());
        }
        let t = Threshold::from_context(context, f64::from_bits(fields.next().unwrap()));
        println!("{} {}", t.limit, t.offset);
    }
}
