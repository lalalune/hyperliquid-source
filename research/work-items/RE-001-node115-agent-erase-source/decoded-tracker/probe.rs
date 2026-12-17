use node115_agent_erase_state::{Moment, erase_decoded};
use node115_nonce_key_decode::sequence::pending::main_map::{Tracker, read_agent_tracker};
use std::io::{self, BufRead};

fn decode(s: &str) -> Tracker {
    let (state, n) =
        read_agent_tracker(s.as_bytes(), 0, 9, &mut Vec::new(), |_, _, _| None).unwrap();
    assert_eq!(n, s.len());
    state
}

fn main() {
    for (i, line) in io::stdin().lock().lines().enumerate() {
        let row = line.unwrap();
        let mut fields = row.split('\t');
        let mut next = || fields.next().unwrap();
        let now = Moment::new(
            next().parse().unwrap(),
            next().parse().unwrap(),
            next().parse().unwrap(),
        )
        .unwrap();
        let name = next();
        let mut tracker = decode(next());
        let expected = decode(next());
        let status = erase_decoded(&mut tracker, [0; 20], name, now);
        assert_eq!(tracker, expected, "case {i}");
        println!("{status}");
    }
}
