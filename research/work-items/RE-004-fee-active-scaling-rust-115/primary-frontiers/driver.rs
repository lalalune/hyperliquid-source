use node115_fee_active_scaling::{apply_primary, PrimaryWords};
use std::io::{self, BufRead};

fn show(w: PrimaryWords) -> String {
    format!("{},{},{},{}", w.protocol, w.net, w.paid, w.recipient_credit)
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let mut raw = [0; 120];
        for chunk in raw.chunks_exact_mut(8) {
            chunk.copy_from_slice(&fields.next().unwrap().to_le_bytes());
        }
        let [protocol, net, paid, recipient_credit] =
            std::array::from_fn(|_| fields.next().unwrap());
        let mut w = PrimaryWords {
            protocol,
            net,
            paid,
            recipient_credit,
        };
        let result = apply_primary(&raw, &mut w, |e, s| print!("{e:?}@{} ", show(s)));
        println!("{result:?} {}", show(w));
    }
}
