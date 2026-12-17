use node115_peer_queue::{attempt::Attempt, current, draw::draw_with};
use std::io::{self, Write};
fn main() {
    let mut out = io::stdout().lock();
    for a in 0..=255u8 {
        for b in 0..=255u8 {
            let mut queue = [[b, a, !a, !b], [a, b, !b, !a]].into();
            let key = draw_with(&mut queue, |_| (a & 1).into()).unwrap();
            let mut slot = [255; 5];
            current::publish(&mut slot, key);
            let p = Attempt::new(key, [a, b])
                .first_poll(-7, 999_999_999)
                .unwrap();
            out.write_all(&slot).unwrap();
            out.write_all(&p.flags).unwrap();
            out.write_all(&p.deadline.0.to_le_bytes()).unwrap();
            out.write_all(&p.deadline.1.to_le_bytes()).unwrap();
            out.write_all(&p.sockaddr()).unwrap();
        }
    }
}
