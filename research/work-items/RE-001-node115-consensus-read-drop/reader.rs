// MIT. Static model of nested read cancellation, never executed.
impl<const N: usize> Future for Timer<N> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context) -> Poll<()> {
        if black_box(true) {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}

#[repr(C)]
struct Packet([u64; 2], Vec<u8>);

fn read() -> impl Future<Output = ()> {
    #[cfg(not(plain))]
    let meta = black_box((true, [0u64; 14]));
    #[cfg(plain)]
    let meta = black_box((1u8, [0u64; 14]));
    async move {
        Timer::<63>(black_box([0; 63])).await;
        if black_box(true) {
            std::future::pending::<()>().await;
        }
        let hdr = black_box([1u64; 2]);
        #[cfg(not(split))]
        let buf = black_box(Packet(hdr, Vec::<u8>::new()));
        #[cfg(split)]
        let buf = black_box(Vec::<u8>::new());
        let idx = black_box([1u64; 2]);
        Timer::<56>(black_box([0; 56])).await;
        if black_box(true) {
            black_box(buf);
        }
        #[cfg(split)]
        black_box(hdr);
        black_box((idx, meta));
    }
}

async fn receive() {
    let mode = black_box(0u8);
    read().await;
    black_box(mode);
}
