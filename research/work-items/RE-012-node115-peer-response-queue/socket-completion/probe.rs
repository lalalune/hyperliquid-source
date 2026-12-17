use node115_peer_queue::{
    attempt::Attempt,
    connect::{
        registration::completion::{Completion, Effect},
        Handoff,
    },
};
use std::io::{self, Write};

fn main() {
    let mut out = io::stdout().lock();
    let poll = Attempt::new([203, 0, 113, 17], [0, 1])
        .first_poll(2, 3)
        .unwrap();
    for kind in [0, 1, 256] {
        for fd in [-1, 0, 33] {
            for tag in [0, 1, 2, 3, 255] {
                for rc in [-2, -1, 0, 1] {
                    for value in [i32::MIN, -1, 0, 115, i32::MAX] {
                        for errno in [0i32, 5, 111, -1] {
                            let words = [kind, 88, 99];
                            let socket = Handoff::Register {
                                fd: 33,
                                interest: 3,
                            }
                            .register(
                                |slot, _| {
                                    *slot = fd;
                                    words
                                },
                                |_| unreachable!(),
                            )
                            .unwrap();
                            let result = poll.complete(
                                socket.poll(|_, _| (tag, errno as u32 as u64)),
                                |action| match action {
                                    Effect::GetOption {
                                        fd: actual,
                                        level,
                                        name,
                                        value: dest,
                                        length,
                                    } => {
                                        assert_eq!(
                                            (actual, level, name, *dest, length),
                                            (fd, 1, 4, 0, 4)
                                        );
                                        *dest = value;
                                        out.write_all(b"G").unwrap();
                                        rc
                                    }
                                    Effect::Errno => {
                                        out.write_all(b"E").unwrap();
                                        errno
                                    }
                                    Effect::EpollDelete {
                                        fd: actual,
                                        epoll_fd_offset,
                                    } => {
                                        assert_eq!(actual, fd);
                                        out.write_all(b"D").unwrap();
                                        out.write_all(&(epoll_fd_offset as u64).to_le_bytes())
                                            .unwrap();
                                        -1
                                    }
                                    Effect::Close(actual) => {
                                        assert_eq!(actual, fd);
                                        out.write_all(b"X").unwrap();
                                        -1
                                    }
                                    Effect::Release(w) => {
                                        assert_eq!(w, words);
                                        out.write_all(b"R").unwrap();
                                        0
                                    }
                                },
                            );
                            match result {
                                Completion::Pending(_) => out.write_all(b"P").unwrap(),
                                Completion::InvalidDescriptor => out.write_all(b"I").unwrap(),
                                Completion::MissingError => out.write_all(b"M").unwrap(),
                                Completion::Error(word) => {
                                    out.write_all(b"F").unwrap();
                                    out.write_all(&word.to_le_bytes()).unwrap();
                                }
                                Completion::Connected {
                                    socket,
                                    address,
                                    port,
                                } => {
                                    assert_eq!((socket.words, socket.fd), (words, fd));
                                    out.write_all(b"C").unwrap();
                                    out.write_all(&address).unwrap();
                                    out.write_all(&port.to_le_bytes()).unwrap();
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
