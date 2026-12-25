use std::collections::VecDeque;
use std::io::{self, BufRead};
use vault_lockup::{lockup_until, Users};

fn main() {
    let mut count = 0;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let fields: Vec<i32> = line
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let mut row = [0; 72];
        row[60..64].copy_from_slice(&fields[0].to_le_bytes());
        let rows = VecDeque::from([row]);
        let mut payload = [0; 184];
        let delay = f64::from(fields[1]) * 86400.0;
        payload[120..128].copy_from_slice(&delay.to_le_bytes());
        let (date, sec, ns) = lockup_until(&payload, &Users::Deque(&rows), &[0; 20]).unwrap();
        assert_eq!([date, sec as i32, ns as i32], fields[2..], "{line}");
        count += 1;
    }
    assert_eq!(count, 11228);
    println!("{count} date vectors passed");
}
