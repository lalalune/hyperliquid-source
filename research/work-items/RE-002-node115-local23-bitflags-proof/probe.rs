// Native comparison oracle. Only the independent bitflags library is linked.
use std::io::{self, Write};

bitflags::bitflags! {
    struct Status: u8 {
        const CREATED = 1;
        const TOUCHED = 4;
        const LOCAL = 128;
        const OTHER = 0x7a;
    }
}

fn main() {
    let mut rows = Vec::new();
    for raw in 0..=u8::MAX {
        for skip_touch_undo in [false, true] {
            let mut status = Status::from_bits(raw).unwrap();
            let fresh = !status.contains(Status::CREATED);
            status.insert(Status::CREATED | Status::LOCAL);
            let touch = !status.contains(Status::TOUCHED);
            status.insert(Status::TOUCHED);
            rows.extend([fresh as u8, touch as u8, status.bits()]);
            if touch && !skip_touch_undo {
                status.remove(Status::TOUCHED);
            }
            status.remove(Status::LOCAL);
            if fresh {
                status.remove(Status::CREATED);
            }
            rows.push(status.bits());
        }
    }
    io::stdout().write_all(&rows).unwrap();
}
