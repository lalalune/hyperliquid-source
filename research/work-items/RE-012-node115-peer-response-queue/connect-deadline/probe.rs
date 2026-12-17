use node115_peer_queue::attempt::Attempt;

fn main() {
    for a in 0..=255u8 {
        let attempt = Attempt::new([a, 0x80, 0, !a], [a, a.rotate_left(3)]);
        print!(
            "{:02x?} {:02x?} {}",
            attempt.key,
            attempt.flags,
            attempt.timeout().as_secs()
        );
        for now in [0, i64::MAX - 60, i64::MAX - 59, i64::MAX - 5, i64::MAX - 4] {
            match attempt.deadline(now, 999_999_999) {
                Some((s, n)) => print!(" {s}.{n}"),
                None => print!(" overflow"),
            }
        }
        println!();
    }
}
