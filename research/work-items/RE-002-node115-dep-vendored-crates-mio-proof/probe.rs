// Ready's Linux constants and from_mio are inserted from checked Tokio source.
#[derive(Clone, Copy)]
struct Ready(usize);

impl std::ops::BitOrAssign for Ready {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl Ready {
    const EMPTY: Self = Self(0);
    // TOKIO
}

fn main() {
    use std::io::Write;
    let mut output = Vec::new();
    for extra in [0, 0x20, 0x80000000, !0x201f_u32] {
        for i in 0..64 {
            let events = extra | (i & 31) | ((i & 32) << 8);
            let raw = libc::epoll_event { events, u64: 2 };
            // On Linux the checked Mio sources wrap this exact type transparently.
            let event = unsafe { &*std::ptr::from_ref(&raw).cast::<mio::event::Event>() };
            output.push(u8::try_from(Ready::from_mio(event).0).unwrap());
        }
    }
    std::io::stdout().write_all(&output).unwrap();
}
