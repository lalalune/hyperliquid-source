//! Owned logical sender for the selected prepared-frame path.
//! Host I/O error mapping and allocation behavior are explicit adapter choices.
use node115_tcp_frame_plan::CHUNK_BYTES;
use node115_write_progress::{BOUNDS_FAILURE, CONTINUE, TRANSFORM, advance, charge};
use std::borrow::Cow;
use std::cell::Cell;
use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Poll as Task, Waker};
use std::time::Duration;

enum Mode<'a> {
    WriteAll,
    Socket,
    Async,
    Cooperative(&'a Cell<Option<u8>>, &'a dyn Fn()),
}

struct Restore<'a>(&'a Cell<Option<u8>>, Option<u8>);
impl Drop for Restore<'_> {
    fn drop(&mut self) {
        self.0.set(self.1);
    }
}

// A pending operation or unwind refunds the provisional unit.
fn poll_progress<R>(
    budget: &Cell<Option<u8>>,
    wake: &dyn Fn(),
    poll: impl FnOnce() -> Task<R>,
) -> Task<R> {
    let Some(left) = budget.get() else {
        return poll();
    };
    let Some(next) = left.checked_sub(1) else {
        wake();
        return Task::Pending;
    };
    let refund = Restore(budget, Some(left));
    budget.set(Some(next));
    let result = poll();
    if result.is_ready() {
        std::mem::forget(refund);
    }
    result
}

/// Logical outcomes of the lower writable-interest poll (0x5cfd010).
pub enum WriteReadiness {
    Ready { bits: u64, generation: u8 },
    Shutdown,
    Pending,
}

impl WriteReadiness {
    /// Writable interest only. The producer shares this slot and word with
    /// the poller and owns notification. Recheck while holding the slot so
    /// publication during registration cannot leave the sender stalled.
    pub fn poll(shared: &AtomicU64, slot: &Mutex<Option<Waker>>, current: &Waker) -> Self {
        fn sample(word: u64) -> WriteReadiness {
            let bits = word & 0xa;
            if word & (1 << 31) != 0 {
                WriteReadiness::Shutdown
            } else if bits != 0 {
                WriteReadiness::Ready {
                    bits,
                    generation: (word >> 16) as u8,
                }
            } else {
                WriteReadiness::Pending
            }
        }
        match sample(shared.load(Ordering::SeqCst)) {
            Self::Pending => {
                let mut saved = slot.lock().unwrap_or_else(|e| e.into_inner());
                match &mut *saved {
                    Some(old) => old.clone_from(current),
                    None => *saved = Some(current.clone()),
                }
                sample(shared.load(Ordering::SeqCst))
            }
            ready => ready,
        }
    }
}

struct SocketWrite<'a, S, R> {
    send: S,
    ready: R,
    shared: &'a AtomicU64,
    budget: &'a Cell<Option<u8>>,
    wake: &'a dyn Fn(),
}

impl<S, R> Write for SocketWrite<'_, S, R>
where
    S: FnMut(&[u8]) -> io::Result<usize>,
    R: FnMut() -> WriteReadiness,
{
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        loop {
            // Only a usable event commits a unit, including when send later fails.
            let mut shutdown = false;
            let event = poll_progress(self.budget, self.wake, || match (self.ready)() {
                WriteReadiness::Ready { bits, generation } => Task::Ready((bits, generation)),
                WriteReadiness::Pending => Task::Pending,
                WriteReadiness::Shutdown => {
                    shutdown = true;
                    Task::Pending
                }
            });
            let Task::Ready((bits, generation)) = event else {
                return Err(if shutdown {
                    io::Error::other("write driver shut down")
                } else {
                    io::ErrorKind::WouldBlock.into()
                });
            };
            let result = (self.send)(data);
            match &result {
                Ok(n) if *n > 0 && *n < data.len() => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                _ => return result,
            }
            // Both CAS loops recheck the generation on every failed exchange.
            // The 32-bit AND clears high bits even when the event mask is zero.
            let mask = 0xff003f ^ (bits & 0x33);
            let _ = self
                .shared
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |word| {
                    ((word >> 16) as u8 == generation).then_some(word & mask)
                });
            if result.is_ok() {
                return result;
            }
            // WouldBlock re-enters readiness, including its budget check.
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Build a chunk timer for a driver with a known monotonic epoch.
/// Supply this from the arm callback of chunk_deadlines. On the first
/// admitted poll, register receives the driver tick and returns a poller
/// owning its registration. The caller provides any cooperative budgeting.
pub fn lazy_timer<T>(
    deadline: Duration,
    epoch: Duration,
    register: impl FnMut(u64) -> T,
) -> impl FnMut() -> std::task::Poll<()>
where
    T: FnMut() -> std::task::Poll<()>,
{
    // Drop the outer handle before the optional entry on both exit paths.
    // None corresponds to tag 2 at timer +0x10, skipped by 0x5a52494.
    let mut state = (register, None);
    move || {
        let (register, entry) = &mut state;
        let poll = entry.get_or_insert_with(|| {
            // 0x5cead70 rounds before subtracting the driver epoch.
            let rounded = deadline
                .checked_add(Duration::from_nanos(999_999))
                .filter(|t| t.as_secs() <= i64::MAX as u64)
                .expect("overflow when adding duration to instant");
            let tick = rounded.saturating_sub(epoch).as_millis();
            register(tick.min(u128::from(u64::MAX - 2)) as u64)
        });
        poll()
    }
}

/// Factory for TimedSender after conversion of the timeout to Duration.
/// Clock readings are nonnegative monotonic times with signed 64-bit seconds.
/// The fallback at #115 0x5cf1ef0 samples the clock independently.
pub fn chunk_deadlines<T>(
    timeout: Duration,
    mut now: impl FnMut() -> Duration,
    mut arm: impl FnMut(usize, Duration) -> T,
) -> impl FnMut(usize) -> T {
    fn add(start: Duration, delay: Duration) -> Option<Duration> {
        start
            .checked_add(delay)
            .filter(|t| t.as_secs() <= i64::MAX as u64)
    }
    move |index| {
        let at = add(now(), timeout).unwrap_or_else(|| {
            add(now(), Duration::from_secs(946_080_000))
                .expect("overflow when adding duration to instant")
        });
        arm(index, at)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Poll {
    Pending,
    Complete,
}

// Field drop order follows #115 0x5a595ac..0x5a595e2, including
// cancellation while the writer is suspended.
struct Buffers {
    wire: Vec<u8>,
    _compressed: Option<Vec<u8>>,
}

pub struct FrameSender {
    frame: Option<Buffers>,
    offset: usize,
    chunk_remaining: usize,
    charged: u64,
    failed: bool,
}

/// A deadline belongs to one wire chunk. Drop it before the buffers
/// on cancellation, as in #115 0x5a595a7 -> 0x5a47750.
pub struct TimedSender<F, T> {
    timer: Option<T>,
    sender: FrameSender,
    arm: F,
}

impl<F, T> TimedSender<F, T>
where
    F: FnMut(usize) -> T,
    T: FnMut() -> std::task::Poll<()>,
{
    /// Arm just before each chunk's first write. The factory receives
    /// the zero-based ordinal and returns a pollable deadline.
    pub fn from_selected(payload: Cow<'_, [u8]>, arm: F) -> io::Result<Self> {
        Ok(Self {
            timer: None,
            sender: FrameSender::from_selected(payload)?,
            arm,
        })
    }

    pub fn charged(&self) -> u64 {
        self.sender.charged()
    }

    pub fn is_released(&self) -> bool {
        self.sender.is_released()
    }

    pub fn poll<W: Write>(&mut self, writer: &mut W) -> io::Result<Poll> {
        self.sender.drive(
            writer,
            Mode::Async,
            &mut self.timer,
            &mut self.arm,
            |timer| timer(),
        )
    }
    /// Share the writer's cooperative budget. None is unconstrained.
    /// The scheduler supplies wake requests and replenishes between polls.
    pub fn poll_cooperative<W: Write>(
        &mut self,
        writer: &mut W,
        budget: &Cell<Option<u8>>,
        wake: &dyn Fn(),
    ) -> io::Result<Poll> {
        self.sender.drive(
            writer,
            Mode::Cooperative(budget, wake),
            &mut self.timer,
            &mut self.arm,
            |timer| timer(),
        )
    }
    /// Poll a valid socket with stable shared readiness storage. Supply a
    /// single nonblocking send attempt and a lower writable-interest poll.
    /// A send WouldBlock retries readiness before considering the timer.
    pub fn poll_socket(
        &mut self,
        send: &mut impl FnMut(&[u8]) -> io::Result<usize>,
        shared: &AtomicU64,
        budget: &Cell<Option<u8>>,
        wake: &dyn Fn(),
        ready: impl FnMut() -> WriteReadiness,
    ) -> io::Result<Poll> {
        self.poll_cooperative(
            &mut SocketWrite {
                send,
                shared,
                budget,
                wake,
                ready,
            },
            budget,
            wake,
        )
    }
}

impl FrameSender {
    /// `marker` and already-selected payload are inputs; no compression is performed.
    pub fn new(payload: &[u8], marker: u8) -> io::Result<Self> {
        Self::build(Cow::Borrowed(payload), marker)
    }

    /// Use the selected raw slice or take ownership of a size-prefixed
    /// LZ4 block. The borrowed slice is needed only during the wire copy.
    pub fn from_selected(payload: Cow<'_, [u8]>) -> io::Result<Self> {
        let marker = u8::from(matches!(payload, Cow::Owned(_)));
        Self::build(payload, marker)
    }

    fn build(payload: Cow<'_, [u8]>, marker: u8) -> io::Result<Self> {
        let size = u32::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "payload exceeds u32"))?;
        let mut frame = Vec::with_capacity(payload.len().saturating_add(5));
        frame.extend_from_slice(&size.to_be_bytes());
        frame.push(marker);
        frame.extend_from_slice(&payload);
        Ok(Self {
            frame: Some(Buffers {
                wire: frame,
                _compressed: match payload {
                    Cow::Owned(bytes) => Some(bytes),
                    Cow::Borrowed(_) => None,
                },
            }),
            offset: 0,
            chunk_remaining: 0,
            charged: 0,
            failed: false,
        })
    }
    pub fn charged(&self) -> u64 {
        self.charged
    }
    pub fn is_released(&self) -> bool {
        self.frame.is_none()
    }

    /// Continue until ready, WouldBlock or error. Mapping a host WouldBlock to
    /// pending is an adapter rule, not a recovered socket/future ABI.
    pub fn poll<W: Write>(&mut self, writer: &mut W) -> io::Result<Poll> {
        self.poll_with_deadline(writer, |_| std::task::Poll::Pending)
    }

    /// Poll an externally armed deadline only when the write would block.
    /// The argument is the zero-based chunk index. Reuse the same deadline
    /// across pending polls of that chunk.
    pub fn poll_with_deadline<W: Write>(
        &mut self,
        writer: &mut W,
        mut deadline: impl FnMut(usize) -> std::task::Poll<()>,
    ) -> io::Result<Poll> {
        self.drive(
            writer,
            Mode::Async,
            &mut None,
            |index| index,
            |index| deadline(*index),
        )
    }

    /// Blocking adapter for the remaining frame. Preserve the original
    /// WouldBlock error and retry interruptions as Write::write_all does.
    /// The caller owns flushing.
    pub fn write_all<W: Write>(mut self, writer: &mut W) -> io::Result<u64> {
        self.drive(
            writer,
            Mode::WriteAll,
            &mut None,
            |_| (),
            |_| unreachable!(),
        )?;
        Ok(self.charged)
    }

    /// Drive a blocking TCP socket until completion or the first error.
    /// #115 0x5cdfd63 only retries readiness for WouldBlock. A blocking
    /// socket can report that error on timeout, so pass it to the caller.
    pub fn write_socket<W: Write>(mut self, writer: &mut W) -> io::Result<u64> {
        self.drive(writer, Mode::Socket, &mut None, |_| (), |_| unreachable!())?;
        Ok(self.charged)
    }

    fn drive<W: Write, T>(
        &mut self,
        writer: &mut W,
        mode: Mode,
        timer: &mut Option<T>,
        mut arm: impl FnMut(usize) -> T,
        mut deadline: impl FnMut(&mut T) -> std::task::Poll<()>,
    ) -> io::Result<Poll> {
        let retry_interrupted = matches!(mode, Mode::WriteAll);
        let polling = matches!(mode, Mode::Async | Mode::Cooperative(..));
        let mut started_with_budget = None;
        loop {
            let Some(frame) = self.frame.as_ref() else {
                return if self.failed {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "sender already failed",
                    ))
                } else {
                    Ok(Poll::Complete)
                };
            };
            let frame = &frame.wire;
            if self.offset == frame.len() {
                self.frame = None;
                return Ok(Poll::Complete);
            }
            let current = timer.get_or_insert_with(|| arm(self.offset / CHUNK_BYTES as usize));
            // 0x5ab66e8 precedes the short-write loop, even on resume.
            if let Mode::Cooperative(budget, _) = mode {
                started_with_budget.get_or_insert_with(|| budget.get() != Some(0));
            }
            if self.chunk_remaining == 0 {
                self.chunk_remaining = (frame.len() - self.offset).min(CHUNK_BYTES as usize);
                self.charged = charge(self.charged, self.chunk_remaining as u64);
            }
            let end = self.offset + self.chunk_remaining;
            match writer.write(&frame[self.offset..end]) {
                Err(e) if retry_interrupted && e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if polling && e.kind() == io::ErrorKind::WouldBlock => {
                    let expiry = if let Mode::Cooperative(budget, wake) = mode {
                        // 0x5ce9516 temporarily removes the limit only if the
                        // write exhausted a previously available budget.
                        let _restore =
                            if started_with_budget == Some(true) && budget.get() == Some(0) {
                                Some(Restore(budget, budget.replace(None)))
                            } else {
                                None
                            };
                        poll_progress(budget, wake, || deadline(current))
                    } else {
                        deadline(current)
                    };
                    if expiry.is_pending() {
                        return Ok(Poll::Pending);
                    }
                    *timer = None;
                    self.frame = None;
                    self.failed = true;
                    return Err(io::ErrorKind::TimedOut.into());
                }
                Err(e) => {
                    *timer = None;
                    self.frame = None;
                    self.failed = true;
                    return Err(e);
                }
                Ok(count) => {
                    let next = advance(
                        self.offset as u64,
                        self.chunk_remaining as u64,
                        0,
                        count as u64,
                    );
                    if next.route == BOUNDS_FAILURE || next.route == TRANSFORM {
                        *timer = None;
                        self.frame = None;
                        self.failed = true;
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write made no valid progress",
                        ));
                    }
                    debug_assert_eq!(next.route, CONTINUE);
                    self.offset = next.pointer as usize;
                    self.chunk_remaining = next.remaining as usize;
                    if self.chunk_remaining == 0 {
                        *timer = None;
                        started_with_budget = None;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fragmented {
        output: Vec<u8>,
        max: usize,
        calls: usize,
        pending_at: Option<usize>,
        requests: Vec<usize>,
    }
    impl Write for Fragmented {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            self.requests.push(data.len());
            if self.pending_at == Some(self.calls) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let n = data.len().min(self.max);
            self.output.extend_from_slice(&data[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    #[test]
    fn short_write_pending_resume_preserves_frame_and_does_not_recharge() {
        let mut s = FrameSender::new(&[7, 8, 9], 0x34).unwrap();
        let mut w = Fragmented {
            output: vec![],
            max: 2,
            calls: 0,
            pending_at: Some(2),
            requests: vec![],
        };
        assert_eq!(s.poll(&mut w).unwrap(), Poll::Pending);
        assert!(!s.is_released());
        assert_eq!(s.charged(), 8);
        assert_eq!(s.poll(&mut w).unwrap(), Poll::Complete);
        assert!(s.is_released());
        assert_eq!(s.charged(), 8);
        assert_eq!(w.output, [0, 0, 0, 3, 0x34, 7, 8, 9]);
    }
    #[test]
    fn multi_chunk_and_empty_payload() {
        for n in [0, 3_999_995, 3_999_996, 4_000_000] {
            let payload = vec![0x5a; n];
            let mut s = FrameSender::new(&payload, 0).unwrap();
            let mut w = Fragmented {
                output: vec![],
                max: usize::MAX,
                calls: 0,
                pending_at: None,
                requests: vec![],
            };
            assert_eq!(s.poll(&mut w).unwrap(), Poll::Complete);
            assert_eq!(&w.output[..4], &(n as u32).to_be_bytes());
            assert_eq!(&w.output[5..], payload);
            assert!(w.requests.iter().all(|x| *x <= 4_000_000));
            assert_eq!(s.charged(), (n + 5) as u64);
        }
    }
    #[test]
    fn zero_progress_releases_frame() {
        for max in [0, 1] {
            let mut s = FrameSender::new(&[1], 1).unwrap();
            let mut w = Fragmented {
                output: vec![],
                max,
                calls: 0,
                pending_at: None,
                requests: vec![],
            };
            if max == 0 {
                assert_eq!(s.poll(&mut w).unwrap_err().kind(), io::ErrorKind::WriteZero);
                assert!(s.is_released());
            } else {
                assert_eq!(s.poll(&mut w).unwrap(), Poll::Complete);
            }
        }
    }
    #[test]
    fn error_after_partial_write_releases_frame() {
        struct Failure {
            calls: usize,
        }
        impl Write for Failure {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.calls += 1;
                if self.calls == 1 {
                    Ok(data.len().min(2))
                } else {
                    Err(io::ErrorKind::BrokenPipe.into())
                }
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut s = FrameSender::new(&[1, 2, 3], 0).unwrap();
        let mut w = Failure { calls: 0 };
        assert_eq!(
            s.poll(&mut w).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert!(s.is_released());
    }
    #[test]
    fn pending_in_second_chunk_resumes_without_charging_twice() {
        struct Writer {
            calls: usize,
            output: Vec<u8>,
        }
        impl Write for Writer {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.calls += 1;
                if self.calls == 3 {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                let n = if self.calls == 2 {
                    3.min(data.len())
                } else {
                    data.len()
                };
                self.output.extend_from_slice(&data[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let payload = vec![0x6a; 4_000_010];
        let mut sender = FrameSender::new(&payload, 7).unwrap();
        let mut writer = Writer {
            calls: 0,
            output: Vec::new(),
        };
        assert_eq!(sender.poll(&mut writer).unwrap(), Poll::Pending);
        assert!(!sender.is_released());
        assert_eq!(sender.charged(), 4_000_015);
        assert_eq!(writer.output.len(), 4_000_003);
        assert_eq!(sender.poll(&mut writer).unwrap(), Poll::Complete);
        assert_eq!(sender.charged(), 4_000_015);
        assert_eq!(&writer.output[..5], &[0, 0x3d, 0x09, 0x0a, 7]);
        assert_eq!(&writer.output[5..], payload);
        assert!(sender.is_released());
    }
}

/// Single writer projection of one live driver registration. No read slot
/// or linked waiters. The shared word is also used by the send CAS loops.
#[derive(Default)]
pub struct WriteDriver {
    pub shared: AtomicU64,
    slot: Mutex<Option<Waker>>,
}

impl WriteDriver {
    pub fn poll(&self, current: &Waker) -> WriteReadiness {
        WriteReadiness::poll(&self.shared, &self.slot, current)
    }

    /// Publish decoded readiness on a live registration (before teardown).
    /// The producer advances 15 bits even though the consumer samples eight.
    pub fn publish(&self, event: u8) {
        assert!(event <= 0x3f);
        let mut old = self.shared.load(Ordering::SeqCst);
        loop {
            let next = (old.wrapping_add(1 << 16) & 0x7fff0000) | (old & 63) | u64::from(event);
            match self
                .shared
                .compare_exchange(old, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => break,
                Err(actual) => old = actual,
            }
        }
        self.notify(event);
    }

    pub fn shutdown(&self) {
        self.shared.fetch_or(1 << 31, Ordering::SeqCst);
        self.notify(0x3f);
    }

    fn notify(&self, event: u8) {
        // Select by incoming bits alone. Release the lock before dispatch.
        if event & 0xa != 0 {
            let saved = self.slot.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(task) = saved {
                task.wake();
            }
        }
    }

    pub fn drive<F, T>(
        &self,
        sender: &mut TimedSender<F, T>,
        send: &mut impl FnMut(&[u8]) -> io::Result<usize>,
        budget: &Cell<Option<u8>>,
        wake: &dyn Fn(),
        current: &Waker,
    ) -> io::Result<Poll>
    where
        F: FnMut(usize) -> T,
        T: FnMut() -> Task<()>,
    {
        sender.poll_socket(send, &self.shared, budget, wake, || self.poll(current))
    }
}

/// Dispatch a successful Linux x86-64 epoll batch to live registrations.
/// Tokens are opaque here. The caller resolves each non-reserved token
/// without turning arbitrary event data into a pointer.
pub fn dispatch_epoll<'a>(
    records: &[[u8; 12]],
    signal: &mut bool,
    mut resolve: impl FnMut(u64) -> &'a WriteDriver,
) {
    for record in records {
        let token = u64::from_le_bytes(record[4..].try_into().unwrap());
        match token {
            0 => continue,
            1 => *signal = true,
            _ => {
                let flags = u32::from_le_bytes(record[..4].try_into().unwrap());
                resolve(token).publish(epoll_ready(flags));
            }
        }
    }
}

fn epoll_ready(flags: u32) -> u8 {
    const IN: u32 = 1;
    const PRI: u32 = 2;
    const OUT: u32 = 4;
    const ERR: u32 = 8;
    const HUP: u32 = 16;
    const RDHUP: u32 = 0x2000;
    let has = |mask| flags & mask != 0;
    let read_closed = has(HUP) || (has(IN) && has(RDHUP));
    let write_closed = has(HUP) || flags == ERR || (has(OUT) && has(ERR));
    u8::from(has(IN | PRI))
        | (u8::from(has(OUT)) << 1)
        | (u8::from(read_closed) << 2)
        | (u8::from(write_closed) << 3)
        | (u8::from(has(PRI)) << 4)
        | (u8::from(has(ERR)) << 5)
}

/// One Linux driver turn after pending registrations are processed.
/// The injected wait returns only the initialized prefix, or a raw errno.
/// Err exposes the driver's fatal branch to the offline caller. EINTR
/// returns normally to the outer driver without a second wait.
pub fn wait_epoll<'events, 'driver>(
    timeout: Option<Duration>,
    signal: &mut bool,
    wait: impl FnOnce(i32) -> Result<&'events [[u8; 12]], i32>,
    resolve: impl FnMut(u64) -> &'driver WriteDriver,
) -> Result<(), i32> {
    let millis = timeout.map_or(-1, |delay| {
        let rounded = delay.as_nanos().div_ceil(1_000_000);
        i32::try_from(rounded).unwrap_or(i32::MAX)
    });
    match wait(millis) {
        Ok(records) => dispatch_epoll(records, signal, resolve),
        Err(4) => {}
        Err(errno) => return Err(errno),
    }
    Ok(())
}

/// Logical signal registry entry for an already initialized driver.
/// The version word represents the uncontended publication path.
#[derive(Default)]
pub struct SignalSlot {
    pub pending: std::sync::atomic::AtomicBool,
    pub subscribed: std::sync::atomic::AtomicBool,
    pub version: AtomicU64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParkFailure {
    Wait(i32),
    Closed,
    Receive(i32),
}

/// Direct I/O park through signal processing, before the next driver hook.
/// The receive adapter supplies Linux recv counts or errno, without live I/O.
/// Fatal branches are reported to the caller for offline inspection.
pub fn park_io<'events, 'driver>(
    timeout: Option<Duration>,
    signal: &mut bool,
    wait: impl FnOnce(i32) -> Result<&'events [[u8; 12]], i32>,
    resolve: impl FnMut(u64) -> &'driver WriteDriver,
    mut receive: impl FnMut(&mut [u8], i32) -> Result<usize, i32>,
    slots: &[SignalSlot],
    mut notify: impl FnMut(usize),
) -> Result<(), ParkFailure> {
    wait_epoll(timeout, signal, wait, resolve).map_err(ParkFailure::Wait)?;
    if !std::mem::take(signal) {
        return Ok(());
    }
    let mut scratch = [0; 128];
    loop {
        match receive(&mut scratch, 0) {
            Ok(0) => return Err(ParkFailure::Closed),
            Ok(_) => continue,
            Err(11) => break,
            Err(errno) => return Err(ParkFailure::Receive(errno)),
        }
    }
    for (index, slot) in slots.iter().enumerate() {
        if slot.pending.swap(false, Ordering::SeqCst) && slot.subscribed.load(Ordering::SeqCst) {
            slot.version.fetch_add(2, Ordering::SeqCst);
            notify(index);
        }
    }
    Ok(())
}

/// One timer-backed I/O park on an initialized driver (0x5cfdd00).
/// The caller supplies the next absolute wheel tick under exclusive access.
/// A missing elapsed duration means the clock precedes the driver epoch.
/// Run park_io and any post-I/O hook inside the park callback. The returned
/// tick is the argument for timer processing at 0x5ceaa20.
pub fn park_timer(
    cached_tick: &mut u64,
    next: Option<u64>,
    limit: Option<Duration>,
    mut elapsed: impl FnMut() -> Option<Duration>,
    park: impl FnOnce(Option<Duration>) -> Result<(), ParkFailure>,
) -> Result<u64, ParkFailure> {
    let mut now = || {
        elapsed()
            .unwrap_or_default()
            .as_millis()
            .min(u128::from(u64::MAX - 2)) as u64
    };
    *cached_tick = next.map_or(0, |tick| tick.max(1));
    let timeout = match next {
        None => limit,
        Some(tick) => {
            let left = Duration::from_millis(tick.saturating_sub(now()));
            Some(limit.map_or(left, |cap| left.min(cap)))
        }
    };
    park(timeout)?;
    Ok(now())
}

/// Occupancy snapshot under the timer driver lock. Levels are ordered
/// from one millisecond per slot to 2^30 milliseconds per slot.
#[derive(Default)]
pub struct TimerWheel {
    pub elapsed: u64,
    pub occupied: [u64; 6],
    pub pending_head: bool,
    pub pending_tail: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Expiration {
    pub level: usize,
    pub slot: u32,
    pub tick: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WheelError {
    TailWithoutHead,
    SlotOverflow,
    TickOverflow,
}

impl TimerWheel {
    /// The tick feeds park_timer. Diagnostic exits are exposed as errors.
    pub fn next_expiration(&self) -> Result<Option<Expiration>, WheelError> {
        if self.pending_head {
            return Ok(Some(Expiration {
                level: 0,
                slot: 0,
                tick: self.elapsed,
            }));
        }
        if self.pending_tail {
            return Err(WheelError::TailWithoutHead);
        }
        for (level, &bits) in self.occupied.iter().enumerate() {
            if bits == 0 {
                continue;
            }
            let width = 1u64 << (level * 6);
            let cursor = self.elapsed / width;
            let distance = bits.rotate_right(cursor as u32).trailing_zeros();
            let slot = (cursor
                .checked_add(u64::from(distance))
                .ok_or(WheelError::SlotOverflow)?
                % 64) as u32;
            let period = width * 64;
            let boundary = self.elapsed / period * period + u64::from(slot) * width;
            // Occupancy of the current slot denotes its next revolution.
            let tick = if boundary <= self.elapsed {
                boundary.checked_add(period).ok_or(WheelError::TickOverflow)?
            } else {
                boundary
            };
            return Ok(Some(Expiration { level, slot, tick }));
        }
        Ok(None)
    }
}

/// Timer fields under exclusive access. The registered tick can differ
/// from the current deadline when the latter has been extended.
pub struct TimerRecord {
    location: Option<Arc<AtomicU64>>,
    pub registered: u64,
    pub state: u64,
    pub waker: Option<Waker>,
    pub wake_state: u64,
    pub result: u8,
}

impl TimerRecord {
    pub fn new(tick: u64, waker: Option<Waker>) -> Self {
        Self {
            location: None,
            registered: tick,
            state: tick,
            waker,
            wake_state: 0,
            result: 0,
        }
    }
}

type TimerList = std::collections::VecDeque<TimerRecord>;

/// FIFO representation of the target's intrusive lists, oldest first.
pub struct TimerQueue {
    wheel: TimerWheel,
    slots: [[TimerList; 64]; 6],
    pending: TimerList,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PollError {
    Wheel(WheelError),
    Reserved,
    Backwards,
}

impl TimerQueue {
    pub fn new(elapsed: u64) -> Self {
        Self {
            wheel: TimerWheel {
                elapsed,
                ..TimerWheel::default()
            },
            slots: std::array::from_fn(|_| std::array::from_fn(|_| TimerList::new())),
            pending: TimerList::new(),
        }
    }

    pub fn elapsed(&self) -> u64 {
        self.wheel.elapsed
    }

    pub fn next_expiry(&self) -> Result<Option<Expiration>, WheelError> {
        self.wheel.next_expiration()
    }

    pub fn slot(&self, level: usize, slot: u32) -> &TimerList {
        &self.slots[level][slot as usize]
    }

    /// Supply a known slot or append a reclassified entry.
    pub fn place(&mut self, level: usize, slot: u32, entry: TimerRecord) {
        self.slots[level][slot as usize].push_back(entry);
        self.wheel.occupied[level] |= 1 << slot;
    }

    /// 0x5cf6510. A diagnostic error ends processing of this snapshot.
    pub fn poll_due(&mut self, now: u64) -> Result<Option<TimerRecord>, PollError> {
        loop {
            if let Some(entry) = self.pending.pop_front() {
                let more = !self.pending.is_empty();
                self.wheel.pending_head = more;
                self.wheel.pending_tail = more;
                return Ok(Some(entry));
            }
            let Some(Expiration { level, slot, tick }) = self
                .next_expiry()
                .map_err(PollError::Wheel)?
                .filter(|e| e.tick <= now)
            else {
                if now < self.elapsed() {
                    return Err(PollError::Backwards);
                }
                self.wheel.elapsed = now;
                return Ok(None);
            };
            self.wheel.occupied[level] &= !(1 << slot);
            let detached = std::mem::take(&mut self.slots[level][slot as usize]);
            for mut entry in detached {
                let deadline = entry.state;
                if deadline >= u64::MAX - 1 {
                    return Err(PollError::Reserved);
                }
                if deadline <= tick {
                    entry.state = u64::MAX - 1;
                    entry.set_registered(u64::MAX);
                    self.pending.push_back(entry);
                    self.wheel.pending_head = true;
                    self.wheel.pending_tail = true;
                } else {
                    entry.set_registered(deadline);
                    let dest = ((deadline ^ tick).ilog2() / 6).min(5);
                    self.place(dest as usize, ((deadline >> (6 * dest)) & 63) as u32, entry);
                }
            }
            self.wheel.elapsed = tick;
        }
    }
}

impl TimerRecord {
    /// Exclusive snapshot of the wake registration interlock at 0x5ceaaa1.
    /// A busy registrar retains the handle and observes the pending wake bit.
    pub fn fire(&mut self) -> Option<Waker> {
        self.finish(0)
    }

    fn finish(&mut self, status: u8) -> Option<Waker> {
        if self.state == u64::MAX {
            return None;
        }
        self.result = status;
        self.state = u64::MAX;
        if self.wake_state != 0 {
            self.wake_state |= 2;
            return None;
        }
        self.waker.take()
    }
}

pub struct TimerDriver {
    pub queue: TimerQueue,
    pub cached_tick: u64,
}

/// Consume the post-park tick from park_timer. Keep completed records with
/// the caller, including handles still held by a concurrent registrar.
/// Invoke each wake outside the lock, even when a full batch ends the queue.
pub fn process_timers(
    driver: &Mutex<TimerDriver>,
    tick: u64,
    completed: &mut Vec<TimerRecord>,
) -> Result<(), PollError> {
    let mut guard = driver.lock().unwrap();
    let now = tick.max(guard.queue.elapsed());
    loop {
        let mut batch = [const { None }; 32];
        let mut count = 0;
        while count < batch.len() {
            let Some(mut entry) = guard.queue.poll_due(now)? else {
                guard.cached_tick = guard
                    .queue
                    .next_expiry()
                    .map_err(PollError::Wheel)?
                    .map_or(0, |e| e.tick.max(1));
                break;
            };
            if let Some(waker) = entry.fire() {
                batch[count] = Some(waker);
                count += 1;
            }
            completed.push(entry);
        }
        drop(guard);
        let full = count == batch.len();
        for handle in batch.into_iter().flatten() {
            handle.wake();
        }
        if !full {
            return Ok(());
        }
        guard = driver.lock().unwrap();
    }
}

impl TimerRecord {
    /// Register the polling task at 0x5ce91b0. A mutex represents each
    /// atomic transition separately so fire can intervene during clone.
    pub fn register(timer: &Mutex<Self>, current: &Waker) {
        use std::panic::{catch_unwind, resume_unwind};
        {
            let mut entry = timer.lock().unwrap();
            match entry.wake_state {
                0 => entry.wake_state = 1,
                2 => {
                    drop(entry);
                    current.wake_by_ref();
                    std::hint::spin_loop();
                    return;
                }
                _ => return,
            }
        }
        let cloned = catch_unwind(|| current.clone());
        let mut entry = timer.lock().unwrap();
        let deferred = entry.wake_state != 1;
        let old = if cloned.is_ok() || deferred {
            entry.waker.take()
        } else {
            None
        };
        entry.wake_state = 0;
        if deferred {
            drop(entry);
            if let Some(previous) = old {
                let _ = catch_unwind(|| previous.wake());
            }
            match cloned {
                Ok(next) => next.wake(),
                Err(payload) => resume_unwind(payload),
            }
        } else {
            match cloned {
                Ok(next) => {
                    entry.waker = Some(next);
                    drop(entry);
                    let _ = catch_unwind(|| drop(old));
                }
                Err(payload) => {
                    drop(entry);
                    resume_unwind(payload);
                }
            }
        }
    }
}

impl TimerRecord {
    /// Poll an initialized chunk timer after cooperative admission.
    /// Driver fields are sampled by the caller for this poll. The epoch
    /// nanosecond sentinel denotes a runtime without time support.
    pub fn poll_entry(
        timer: &Mutex<Self>,
        current: &Waker,
        epoch_nanos: u32,
        shutdown: u8,
    ) -> Task<()> {
        if epoch_nanos == 1_000_000_000 {
            panic!("timers disabled");
        }
        if shutdown != 0 {
            panic!("timer driver shutting down");
        }
        // Even a completed timer registers first. Releasing the previous
        // handle can run user code, so read the completion word afterwards.
        Self::register(timer, current);
        let (state, result) = {
            let entry = timer.lock().unwrap();
            (entry.state, entry.result)
        };
        if state != u64::MAX {
            return Task::Pending;
        }
        if result != 0 {
            panic!("timer failed with status {result}");
        }
        Task::Ready(())
    }
}

impl TimerQueue {
    /// Insert a detached entry (0x5cf6880). Return the requested tick on
    /// success, or transfer the elapsed entry back for immediate completion.
    pub fn insert_timer(&mut self, mut entry: TimerRecord) -> Result<u64, TimerRecord> {
        let tick = entry.state;
        assert!(tick != u64::MAX, "Timer already fired");
        entry.set_registered(tick);
        let elapsed = self.elapsed();
        if tick <= elapsed {
            return Err(entry);
        }
        let level = ((tick ^ elapsed).ilog2() / 6).min(5);
        let slot = (tick >> (6 * level)) & 63;
        self.place(level as usize, slot as u32, entry);
        Ok(tick)
    }
}

/// Register a detached chunk timer (0x5cea881 onward). Supply shutdown
/// as sampled under exclusive access. The driver unpark callback runs
/// under the lock and must not reenter it. A returned entry is detached,
/// while a queued entry passes to process_timers.
pub fn arm_timer(
    driver: &Mutex<TimerDriver>,
    entry: TimerRecord,
    tick: u64,
    shutdown: bool,
    unpark: &dyn Fn(),
) -> Option<TimerRecord> {
    arm_locked(driver.lock().unwrap(), entry, tick, shutdown, unpark)
}

/// Stable identity for one timer across moves between FIFO lists. The
/// shared tick is only a lookup hint. Check identity under the driver lock.
pub struct TimerHandle(Arc<AtomicU64>);

impl TimerRecord {
    pub fn track(&mut self) -> TimerHandle {
        TimerHandle(
            self.location
                .get_or_insert_with(|| Arc::new(AtomicU64::new(self.registered)))
                .clone(),
        )
    }

    fn set_registered(&mut self, tick: u64) {
        self.registered = tick;
        if let Some(location) = &self.location {
            location.store(tick, Ordering::Relaxed);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct NotQueued;

impl TimerQueue {
    fn unlink(&mut self, id: &TimerHandle) -> Result<TimerRecord, NotQueued> {
        self.update_or_unlink(id, None)?.ok_or(NotQueued)
    }

    // A reset compares the current state, but finds the list by registration.
    fn update_or_unlink(
        &mut self,
        id: &TimerHandle,
        reset: Option<u64>,
    ) -> Result<Option<TimerRecord>, NotQueued> {
        let registered = id.0.load(Ordering::Relaxed);
        let take = |list: &mut TimerList| {
            let i = list
                .iter()
                .position(|e| {
                    e.location
                        .as_ref()
                        .is_some_and(|key| Arc::ptr_eq(key, &id.0))
                })
                .ok_or(NotQueued)?;
            if let Some(tick) = reset.filter(|&tick| list[i].state <= tick) {
                list[i].state = tick;
                return Ok(None);
            }
            Ok(list.remove(i))
        };
        if registered == u64::MAX {
            let entry = take(&mut self.pending)?;
            self.wheel.pending_head = !self.pending.is_empty();
            self.wheel.pending_tail = self.wheel.pending_head;
            return Ok(entry);
        }
        // 0x5cea7fa selects the level using registration, not current state.
        let level = (((registered ^ self.elapsed()) | 63).ilog2() / 6).min(5) as usize;
        let slot = ((registered >> (6 * level)) & 63) as usize;
        let list = &mut self.slots[level][slot];
        let entry = take(list)?;
        if list.is_empty() {
            self.wheel.occupied[level] ^= 1 << slot;
        }
        Ok(entry)
    }
}

/// Reset an initialized, linked timer at an already converted driver tick.
/// Model the successful CAS at 0x5ceaf55 under exclusive access. Equal or
/// later deadlines retain their FIFO position and original registration
/// until wheel polling. Only shortening enters the driver shutdown check.
/// As with rearm_timer, unpark runs under the lock and must not reenter it.
pub fn reset_linked_timer(
    driver: &Mutex<TimerDriver>,
    id: &TimerHandle,
    tick: u64,
    shutdown: bool,
    unpark: &dyn Fn(),
) -> Result<Option<TimerRecord>, NotQueued> {
    assert!(tick <= u64::MAX - 2);
    let mut guard = driver.lock().unwrap();
    let Some(entry) = guard.queue.update_or_unlink(id, Some(tick))? else {
        return Ok(None);
    };
    Ok(arm_locked(guard, entry, tick, shutdown, unpark))
}

/// Reregister a still-linked timer under one lock. For an already returned
/// record the owner must use arm_timer instead.
pub fn rearm_timer(
    driver: &Mutex<TimerDriver>,
    id: &TimerHandle,
    tick: u64,
    shutdown: bool,
    unpark: &dyn Fn(),
) -> Result<Option<TimerRecord>, NotQueued> {
    let mut guard = driver.lock().unwrap();
    let entry = guard.queue.unlink(id)?;
    Ok(arm_locked(guard, entry, tick, shutdown, unpark))
}

fn arm_locked(
    mut guard: MutexGuard<'_, TimerDriver>,
    mut entry: TimerRecord,
    tick: u64,
    shutdown: bool,
    unpark: &dyn Fn(),
) -> Option<TimerRecord> {
    if !shutdown {
        entry.state = tick;
        match guard.queue.insert_timer(entry) {
            Ok(requested) => {
                if requested < guard.cached_tick || guard.cached_tick == 0 {
                    unpark();
                }
                return None;
            }
            Err(elapsed) => entry = elapsed,
        }
    }
    let notify = entry.finish(u8::from(shutdown));
    drop(guard);
    if let Some(handle) = notify {
        handle.wake();
    }
    Some(entry)
}

/// Clear a linked chunk timer during cleanup (0x5ceafd0). Unlike deadline
/// expiry, cancellation drops a claimed waker under the lock without waking.
/// A busy registrar retains its handle in the returned record.
pub fn cancel_timer(
    driver: &Mutex<TimerDriver>,
    id: &TimerHandle,
) -> Result<TimerRecord, NotQueued> {
    let mut guard = driver.lock().unwrap();
    let mut entry = guard.queue.unlink(id)?;
    drop(entry.fire());
    drop(guard);
    Ok(entry)
}
