use node115_peer_queue::connect::{registration::Readiness, Handoff};
use std::io::{self, Write};

fn main() {
    let mut out = io::stdout().lock();
    for tag in [0, 1, 2, 0x100000002, u64::MAX] {
        for fd in [0i32, 47, i32::MAX] {
            for byte in 0..=255 {
                let result = Handoff::Register { fd: 7, interest: 3 }.register(
                    |slot, interest| {
                        assert_eq!((*slot, interest), (7, 3));
                        *slot = fd;
                        [tag, 81, 92]
                    },
                    |closed| out.write_all(&closed.to_le_bytes()).unwrap(),
                );
                match result {
                    Err(error) => out.write_all(&error.to_le_bytes()).unwrap(),
                    Ok(socket) => {
                        let Readiness::Pending(saved) = socket.poll(|s, mode| {
                            assert_eq!((s.fd, s.words, mode), (fd, [tag, 81, 92], 1));
                            (3, 64)
                        }) else {
                            panic!()
                        };
                        for (offset, value) in saved.saved_tags() {
                            out.write_all(&[u8::try_from(offset).unwrap(), value])
                                .unwrap();
                        }
                        match saved.resume(|s, mode| {
                            assert_eq!((s.fd, s.words, mode), (fd, [tag, 81, 92], 1));
                            (byte, 61)
                        }) {
                            Readiness::Pending(_) => out.write_all(b"P").unwrap(),
                            Readiness::Failed(_, word) => {
                                out.write_all(&word.to_le_bytes()).unwrap()
                            }
                            Readiness::CheckError(_) => out.write_all(b"G").unwrap(),
                        }
                    }
                }
            }
        }
    }
}
