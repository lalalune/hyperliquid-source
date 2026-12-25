// Pure Linux interest oracle. The verifier appends the licensed conversion
// methods from the checked-out Tokio and Mio files to a temporary copy.
use tokio::io::Interest;
use libc::{EPOLLET, EPOLLIN, EPOLLOUT, EPOLLPRI, EPOLLRDHUP};

fn main() {
    assert_eq!(std::mem::size_of::<libc::epoll_event>(), 12);
    assert_eq!(std::mem::offset_of!(libc::epoll_event, events), 0);
    assert_eq!(std::mem::offset_of!(libc::epoll_event, u64), 4);
    assert_eq!(libc::EPOLL_CTL_ADD, 1);
    for bits in 1u8..16 {
        let mut selected = None;
        for (index, interest) in [
            Interest::READABLE, Interest::WRITABLE, Interest::PRIORITY, Interest::ERROR,
        ].into_iter().enumerate() {
            if bits & (1 << index) != 0 {
                selected = Some(selected.map_or(interest, |other: Interest| other | interest));
            }
        }
        let mio = selected.unwrap().to_mio();
        // Observe this compiler's one-byte representation for the ET_REL input.
        let byte = unsafe { std::mem::transmute::<mio::Interest, u8>(mio) };
        println!("{} {} {}", (bits & 3) | ((bits & 12) << 2), byte, interests_to_epoll(mio));
    }
}
