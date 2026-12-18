// MIT. The descriptor is real. Registration, context and awaitable are layout probes.
#[cfg(not(tokio_test))]
use socket::TcpListener;
#[cfg(tokio_test)]
use tokio::net::TcpListener;
#[cfg(not(tokio_test))]
mod socket {
    use std::hint::black_box;
    use std::os::fd::OwnedFd;
    #[repr(C)]
    struct Registration(char, Box<dyn Send>);
    impl Drop for Registration {
        #[inline(never)]
        fn drop(&mut self) {
            assert!(black_box(self.0) != 'x')
        }
    }
    pub struct TcpListener {
        fd: Option<OwnedFd>,
        registration: Registration,
        token: u32,
        extra: u32,
        flag: u32,
    }
    #[inline(never)]
    fn deregister(s: &mut TcpListener) {
        assert!(black_box(s).token != 11)
    }
    impl Drop for TcpListener {
        #[inline(always)]
        fn drop(&mut self) {
            deregister(self)
        }
    }
}
#[repr(C)]
struct Context(Mode, [u64; 2], Box<dyn Send>);
impl Drop for Context {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self.1[0]) != 11)
    }
}
#[cfg(not(wide))]
const WORDS: usize = 50;
#[cfg(wide)]
const WORDS: usize = 51;
struct Wait([u64; WORDS], UnsafeCell<Box<dyn Send>>);
impl Drop for Wait {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self.0[0]) != 12)
    }
}
impl Future for Wait {
    type Output = ();
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context) -> std::task::Poll<()> {
        std::task::Poll::Pending
    }
}
fn listen<const N: usize>(
    peer: Ref<N>,
    pair: Option<(Ref<1>, Ref<3>)>,
    state: Arc<Shared>,
    auth: Auth,
    listener: TcpListener,
    context: Context,
    flag: bool,
    tag: bool,
    cx: &mut std::task::Context,
) {
    retain(
        async move {
            let config = Config {
                listener: Arc::new(shared::Cell(Box::new(true), [0; 4])),
                peer,
                policy: pair.map(|(a, b)| {
                    Full(
                        a,
                        Arc::new(shared::Cell(Box::new(true), [0; 2])),
                        b,
                        Mode::A,
                    )
                }),
                state,
                auth: black_box_auth(&auth),
            };
            black_box((&listener, &context, flag, tag));
            Wait([0; WORDS], UnsafeCell::new(Box::new(true))).await;
            black_box(&config);
        },
        cx,
    )
}
#[inline(never)]
fn black_box_auth(t: &Auth) -> Auth {
    black_box(t);
    Auth::Idle
}
#[unsafe(no_mangle)]
pub fn pins() {
    black_box(listen::<5> as *const ());
    black_box(listen::<6> as *const ());
    black_box(std::ptr::drop_in_place::<Option<(Ref<1>, Ref<3>)>> as *const ());
    black_box(std::ptr::drop_in_place::<TcpListener> as *const ());
}
