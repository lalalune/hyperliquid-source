use spot::{GrowthStop, QueueStorage};
use std::io::{self, BufRead};

fn main() {
    let mut args = std::env::args().skip(1).map(|s| s.parse::<u64>().unwrap());
    let old = args.next().unwrap();
    let new = args.next().unwrap();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let fields: Vec<_> = line.split_whitespace().collect();
        assert_eq!(fields.len(), 9);
        let word = |i: usize| fields[i].parse::<u64>().unwrap();
        let mut queue = QueueStorage {
            capacity: word(0),
            buffer: if word(0) == 0 { 8 } else { old },
        };
        let mut request = (0, 0);
        let status = queue.grow(|prior, bytes| {
            request = (prior.unwrap_or(0), bytes);
            if word(1) == 1 { new } else { 0 }
        });
        let outcome = match status {
            Ok(()) => ("ok", 0, 0),
            Err(GrowthStop::Capacity) => ("capacity", 0, 0),
            Err(GrowthStop::Allocation { alignment, bytes }) => ("allocation", alignment, bytes),
        };
        assert_eq!(
            (request, outcome, queue.capacity, queue.buffer),
            (
                (word(2), word(3)),
                (fields[4], word(5), word(6)),
                word(7),
                word(8)
            ),
            "growth mismatch: {line}"
        );
    }
}
