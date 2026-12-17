//! Traffic reporter poll at #115 0x4781880 (task traffic_logger, vtable
//! 0x6497428). The async loop waits with the f64-second LU delay
//! (base/src/lu.rs Locations 63:46, 74:57, 75:5), snapshots the global
//! traffic map under a parking_lot lock, sorts the rows and hands them to
//! the line writer. Only the poll body is compared. Callees outside it are
//! boundary stand-ins with the observed call shape, not reconstructions.
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    future::Future,
    net::Ipv4Addr,
    pin::Pin,
    sync::LazyLock,
    task::{Context, Poll},
    time::Duration,
};
use tokio::runtime::Handle;

use boundary::Counter;

/// Timer future as the poll sees it: a scheduler handle (dropped inline at
/// +0xc8) and the rest, released by a separate call on +0xd8 (0x4780ef0).
/// Same boundary as the delay-poll packet.
pub struct Waiting {
    _handle: Handle,
    _timer: TimerSlot,
}
pub struct TimerSlot {
    _storage: [u64; 12],
}
unsafe extern "Rust" {
    // Construction through GOT 0x64e13a0, poll through GOT 0x64e0858.
    #[track_caller]
    fn start(interval: Duration) -> Waiting;
    fn drive(task: &mut Waiting, cx: &mut Context<'_>) -> Poll<()>;
    fn cancel(slot: &mut TimerSlot);
}
#[inline(never)]
fn release_timer(slot: &mut TimerSlot) {
    unsafe { cancel(slot) }
}
impl Drop for TimerSlot {
    fn drop(&mut self) {
        release_timer(self)
    }
}
impl Future for Waiting {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        unsafe { drive(&mut self, cx) }
    }
}

/// The 0xb0-byte daily line writer at task offset 0. Its drop glue is the
/// direct call 0x4780d00 on the unwind path.
pub struct Writer {
    state: [u64; 22],
}
#[inline(never)]
fn close_writer(w: &mut Writer) {
    boundary::close(&mut w.state)
}
impl Drop for Writer {
    fn drop(&mut self) {
        close_writer(self)
    }
}
pub fn open() -> Writer {
    Writer { state: boundary::state() }
}

pub type Key = (Ipv4Addr, u16, u8);

fn wait(interval: f64) -> impl Future<Output = ()> {
    async move {
        unsafe { start(Duration::from_secs_f64(interval)) }.await;
    }
}
async fn delay(seconds: f64) {
    match &seconds {
        0.0 => (),
        value => wait(*value).await,
    }
}

// Lock byte 0x64fdc20, map at +8, Once at +0x38 (0x64fdc58).
static TRAFFIC: LazyLock<Mutex<HashMap<Key, Counter>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn order(row: &(Key, f64)) -> u64 {
    let bits = row.1.to_bits();
    if row.1.is_sign_negative() { bits } else { bits ^ (i64::MAX as u64) }
}
// 0x476f920: writer in RSI, rows by pointer in RDX and a 12-byte value
// returned through RDI. The caller ignores it. The stand-in owns and mutates
// its Vec like a real consumer: if LLVM may infer it read-only, MemCpyOpt
// passes the caller slot instead of the copy the target makes before the call.
#[inline(never)]
fn consume(w: &mut Writer, mut rows: Vec<(Key, f64)>) -> [u32; 3] {
    let stamp = boundary::now();
    boundary::emit(&mut w.state, &stamp, &rows);
    std::hint::black_box(&mut rows);
    stamp
}

pub fn traffic(mut writer: Writer) -> Box<dyn Future<Output = ()> + Send> {
    Box::new(async move {
        loop {
            delay(30.0).await;
            // Lock byte 0x64fdc20; the raw table iterator is built inline and
            // passed by pointer to from_iter 0x477d440. The guard is a
            // temporary of the let, so a failed unlock (0x64e0f38) unwinds
            // through the drop of the live rows.
            let mut rows: Vec<_> = TRAFFIC
                .lock()
                .iter()
                .map(|(k, c)| (*k, boundary::rate(c)))
                .collect();
            rows.sort_by_key(order);
            consume(&mut writer, rows);
        }
    })
}
