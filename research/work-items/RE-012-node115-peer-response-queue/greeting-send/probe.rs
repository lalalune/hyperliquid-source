use node115_peer_queue::{
    attempt::Attempt,
    connect::registration::{
        completion::greeting::{append, Writer},
        Socket,
    },
};
use std::io::{self, Write};
fn main() {
    let mut out = io::stdout().lock();
    for pair in 0u16..=u16::MAX {
        let flags = pair.to_le_bytes();
        let poll = Attempt::new([192, 0, 2, 99], flags)
            .first_poll(0, 0)
            .unwrap();
        let socket = Socket {
            words: [1, 6, 7],
            fd: 31,
        };
        let ready = poll.complete(socket.poll(|_, _| (0, 0)), |_| 0);
        let g = poll.greeting(ready).unwrap();
        assert_eq!(
            (g.socket.words, g.socket.fd, g.address, g.port),
            ([1, 6, 7], 31, [192, 0, 2, 99], 4001)
        );
        out.write_all(&g.payload).unwrap();
        out.write_all(&g.timeout_seconds.to_le_bytes()).unwrap();
        for spare in 0..=3 {
            let mut w = Writer {
                context: [47, 89],
                bytes: Vec::with_capacity(1 + spare),
            };
            w.bytes.push(0xa5);
            let mut tag = u64::MAX;
            let result = append(&mut tag, &&flags, &mut w);
            assert!(std::ptr::eq(result, &tag));
            assert_eq!(w.context, [47, 89]);
            out.write_all(&tag.to_le_bytes()).unwrap();
            out.write_all(&w.bytes).unwrap();
        }
    }
}
