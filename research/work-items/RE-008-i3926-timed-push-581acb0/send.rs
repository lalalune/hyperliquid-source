// Model the two sends in the consensus server worker. The earlier
// notification and digest calculation are outside this comparison.
use chrono::{Duration, NaiveDateTime};
use std::sync::{atomic::{AtomicU64, Ordering}, Arc};

#[repr(C)]
pub struct Timed {
    stamp: NaiveDateTime,
    bytes: Arc<Vec<u8>>,
}

#[repr(C)]
pub struct Output<T> {
    end: mpsc::UnboundedSender<T>,
    count: Arc<AtomicU64>,
    extra: [u64; 3],
}

impl<T> Output<T> {
    fn send(&self, value: T) {
        self.count.fetch_add(1, Ordering::SeqCst);
        if self.end.send(value).is_err() {
            self.count.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

#[no_mangle]
pub fn dispatch(frames: &Output<Frame>, buffers: &Output<Timed>, bytes: Bytes, now: NaiveDateTime) {
    frames.send(Frame::Plain(bytes.clone()));
    let stamp = now
        .checked_add_signed(Duration::milliseconds(70))
        .unwrap_or(NaiveDateTime::MAX);
    buffers.send(Timed { stamp, bytes });
}

pub fn run() {
    black_box(dispatch as fn(_, _, _, _));
}
