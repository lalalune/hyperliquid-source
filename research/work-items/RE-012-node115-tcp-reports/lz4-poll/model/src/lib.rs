//! LZ4 statistics reporter poll at #115 0x4784e90 (task lz4_stats, vtable
//! 0x6497698). The async loop waits 300 s with the f64-second LU delay,
//! drains the global compression map under a parking_lot lock while
//! accumulating three totals, writes the rows when there are any and the
//! aggregate when the raw total is nonzero. Only the poll body is compared.
//! Callees outside it are boundary stand-ins with the observed call shape, not reconstructions.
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

pub struct Sample {
    pub raw: u64,
    pub blocks: u64,
    pub ratio: f64,
}
// Lock byte 0x64fdcc0, map at +8, Once at +0x38 (0x64fdcf8).
static LZ4: LazyLock<Mutex<HashMap<Key, Counter>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

// 0x476f4a0 (rows) and 0x476f710 (aggregate): writer in RSI, payload by
// pointer in RDX, 12-byte value returned through RDI and ignored. The rows
// stand-in must own and mutate its payload like the real consumer: if LLVM
// may infer it read-only, MemCpyOpt passes the caller's Vec slot instead of
// the copy the target makes before the call.
pub struct Lz4Rows(Vec<(Key, Sample)>);

#[inline(never)]
fn write_rows(w: &mut Writer, mut rows: Lz4Rows) -> [u32; 3] {
    let stamp = boundary::now();
    boundary::emit(&mut w.state, &stamp, &rows.0);
    std::hint::black_box(&mut rows);
    stamp
}
#[inline(never)]
fn write_total(w: &mut Writer, total: (u64, u64, f64)) -> [u32; 3] {
    let stamp = boundary::now();
    boundary::emit(&mut w.state, &stamp, &[total]);
    stamp
}

pub fn lz4(mut writer: Writer) -> Box<dyn Future<Output = ()> + Send> {
    Box::new(async move {
        loop {
            delay(300.0).await;
            let mut raw = 0;
            let mut encoded = 0;
            let mut blocks = 0;
            // Accumulators at rsp+0x20/+0x28/+0x8 are captured by the
            // closure passed to 0x477d970. The guard is a temporary of the let.
            let rows: Vec<_> = LZ4
                .lock()
                .iter()
                .filter_map(|(k, c)| {
                    let s = boundary::sample(c)?;
                    raw += s.0;
                    encoded += s.1;
                    blocks += s.2;
                    Some((*k, Sample { raw: s.0, blocks: s.2, ratio: s.1 as f64 / s.0 as f64 }))
                })
                .collect();
            if !rows.is_empty() {
                write_rows(&mut writer, Lz4Rows(rows));
            }
            if raw > 0 {
                let ratio = encoded as f64 / raw as f64;
                write_total(&mut writer, (raw, blocks, ratio));
            }
        }
    })
}
