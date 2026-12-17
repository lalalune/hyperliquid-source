use node115_peer_queue::{
    attempt::Attempt,
    connect::{Handoff, Request},
};
use std::io::{self, Write};

fn main() {
    let mut out = io::stdout().lock();
    let poll = Attempt::new([192, 0, 2, 7], [1, 0])
        .first_poll(5, 1)
        .unwrap();
    for fd in [i32::MIN, -1, 0, 9, i32::MAX] {
        for rc in [i32::MIN, -1, 0, 1, i32::MAX] {
            for errno in (-1..=255).chain([i32::MIN, i32::MAX, 0x10073]) {
                let result = poll.handoff(|op| match op {
                    Request::Socket {
                        family,
                        kind,
                        protocol,
                    } => {
                        out.write_all(b"S").unwrap();
                        for n in [family, kind, protocol] {
                            out.write_all(&n.to_le_bytes()).unwrap();
                        }
                        fd
                    }
                    Request::Connect { fd, address } => {
                        out.write_all(b"C").unwrap();
                        out.write_all(&fd.to_le_bytes()).unwrap();
                        out.write_all(&address).unwrap();
                        rc
                    }
                    Request::Errno => {
                        out.write_all(b"E").unwrap();
                        errno
                    }
                    Request::Close(fd) => {
                        out.write_all(b"X").unwrap();
                        out.write_all(&fd.to_le_bytes()).unwrap();
                        -1
                    }
                });
                match result {
                    Handoff::Register { fd, interest } => {
                        out.write_all(b"R").unwrap();
                        out.write_all(&fd.to_le_bytes()).unwrap();
                        out.write_all(&interest.to_le_bytes()).unwrap();
                    }
                    Handoff::Error(e) => {
                        out.write_all(b"F").unwrap();
                        out.write_all(&e.to_le_bytes()).unwrap();
                    }
                }
            }
        }
    }
}
