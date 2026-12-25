// Input selection comes from the existing next_ip fixture.
use std::io::BufRead;

fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [chain, state, split, lock, cursor, address] =
            std::array::from_fn(|_| fields.next().unwrap());
        print!("{cursor} {address}");
        if lock != 0 {
            println!(" acquire");
            continue;
        }
        // The shared record is updated before the connector is initialized.
        print!(" {address}");
        if fields.next().unwrap() != 0 {
            println!(" release");
            continue;
        }
        let timeout: f64 = if state == 0 { 5.0 } else { 60.0 };
        let greeting = [state as u8, split as u8, 1];
        println!(
            " {chain} {address} {} {} {} {}",
            greeting[0],
            greeting[1],
            greeting[2],
            timeout.to_bits()
        );
    }
}
