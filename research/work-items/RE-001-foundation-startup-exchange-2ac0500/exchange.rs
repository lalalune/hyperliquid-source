// MIT. Layout probes for the four awaits. These opaque leaves only model
// out-of-line drops. The poll implementations are never run.
opaque!(Dial, 21, 15);
opaque!(Write, 93, 16);
opaque!(Open, 20, 17);
opaque!(ReadHeader, 54, 18);
opaque!(Payload, 56, 19);

async fn dial_x(_copy: [u64; 9]) {
    Dial([0; 21]).await;
}

async fn write_x(_copy: [u64; 4]) {
    let tail = black_box(0u64);
    Write([0; 93]).await;
    black_box(tail);
}

async fn send_x() {
    let frame = Vec::<u8>::new();
    let context = black_box([0u8; 9]);
    let flags = black_box([0u8; 7]);
    write_x([0; 4]).await;
    black_box((flags, context, &frame));
}

#[repr(C)]
struct ReadState([u64; 2], Vec<u8>);

async fn read_x() {
    ReadHeader([0; 54]).await;
    std::future::pending::<()>().await;
    let tail = black_box([0u64; 2]);
    let state = ReadState([0; 2], Vec::new());
    Payload([0; 56]).await;
    drop(state);
    black_box(tail);
}

#[repr(C)]
struct ReadPad<T>([u64; 16], T);
impl<T: Future<Output = ()>> Future for ReadPad<T> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Cx<'_>) -> Poll<()> {
        Poll::Pending
    }
}

async fn receive_x() {
    let b = black_box(0u8);
    ReadPad([0; 16], read_x()).await;
    black_box(b);
}

#[repr(C)]
struct Connected([u64; 27], Open);

async fn op_x() {
    let retained = black_box([0u8; 4]);
    #[cfg(shift)]
    let flag = black_box(true);
    if black_box(true) {
        {
            {
                let meta = black_box([0u64; 4]);
                dial_x([0; 9]).await;
                black_box(meta);
            }
            let stream = Connected([0; 27], Open([0; 20]));
            {
                let meta = black_box([0u64; 3]);
                send_x().await;
                black_box(meta);
            }
            {
                let meta = black_box([0u64; 4]);
                receive_x().await;
                black_box(meta);
            }
            if black_box(true) {
                drop(stream);
            }
        }
        // A second conditional owner in a separate scope. Only the layout
        // effect of the additional drop flag is inferred.
        #[cfg(not(any(shift, omit)))]
        {
            let problem;
            if black_box(true) {
                problem = unsafe { failure() };
            }
        }
    }
    let meta = black_box([0u64; 3]);
    let bit = black_box(0u8);
    black_box(bit);
    sleep_outer().await;
    black_box((retained, meta, bit));
    #[cfg(shift)]
    black_box(flag);
}

fn ptr_x<T>(_: fn() -> T) -> unsafe fn(*mut T) {
    const { assert!(std::mem::size_of::<T>() == 1248) }
    std::ptr::drop_in_place::<T>
}
#[no_mangle]
pub fn expose_x() -> *const () {
    ptr_x(op_x) as *const ()
}
struct Deadline<F>(F, Delay, [u64; 4]);
impl<F: Future<Output = ()>> Future for Deadline<F> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Cx<'_>) -> Poll<()> {
        Poll::Pending
    }
}
async fn exchange0x<T: Future<Output = ()>>(e: T) {
    let b = black_box(0u8);
    let extra = black_box([0u64; 4]);
    Deadline(e, unsafe { delay() }, [0; 4]).await;
    black_box(extra);
    black_box(b);
}
async fn exchange1x<T: Future<Output = ()>>(copy: [u64; 3], e: T, tail: u64) {
    exchange0x(e).await
}
async fn firstx(copy: [u64; 3], d: u16, f: u8) {
    exchange1x(copy, op_x(), 0).await;
    let value = black_box(1u64);
    let p = unsafe { failure() };
    let q = unsafe { failure() };
    let r = unsafe { failure() };
    black_box((p, q, r));
    Stream([0; 284]).await;
    black_box(value);
}
async fn cyclex() {
    let vec = Vec::<u32>::new();
    let copy = black_box([0u64; 8]);
    firstx([0; 3], 0, 0).await;
    transfer3().await;
    let value = black_box([0u64; 3]);
    sleep_outer().await;
    black_box((value, &vec, copy));
}
#[no_mangle]
pub fn expose_cyclex() -> *const () {
    cycle_drop(cyclex) as *const ()
}
fn deadline_drop<F>(_: fn() -> F) -> unsafe fn(*mut Deadline<F>) {
    std::ptr::drop_in_place::<Deadline<F>>
}
#[no_mangle]
pub fn expose_deadline() -> *const () {
    deadline_drop(op_x) as *const ()
}
