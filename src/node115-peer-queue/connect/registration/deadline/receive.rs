//! Suspension after the frame poll returns 0x8000000000000001.
//! D and T own the active driver reference and timer. B owns the body
//! allocation (normally Vec<u8>). Field order also governs unwind cleanup.
use super::{FirstPoll, Receive, Socket};
use std::task::Poll;

pub enum SuspendedRead<D, T, B = Vec<u8>> {
    Header(D, T),
    Body(D, T, B),
}

struct Stream<R: FnOnce(Socket)>(Option<(Receive, R)>);

impl<R: FnOnce(Socket)> Drop for Stream<R> {
    fn drop(&mut self) {
        if let Some((receive, release)) = self.0.take() {
            release(receive.socket);
        }
    }
}

/// Dropping this state cancels the read before releasing the stream.
pub struct Waiting<D, T, B, R: FnOnce(Socket)> {
    read: SuspendedRead<D, T, B>,
    stream: Stream<R>,
}

impl Receive {
    /// Supply the originating attempt and a pending read. None means the
    /// outer deadline expired and all receive resources have been released.
    pub fn suspend<D, T, B, R: FnOnce(Socket)>(
        self,
        attempt: &FirstPoll,
        read: SuspendedRead<D, T, B>,
        outer: impl FnOnce((i64, u32)) -> Poll<()>,
        release: R,
    ) -> Option<Waiting<D, T, B, R>> {
        let waiting = Waiting {
            read,
            stream: Stream(Some((self, release))),
        };
        outer(attempt.deadline).is_pending().then_some(waiting)
    }
}

impl<D, T, B, R: FnOnce(Socket)> Waiting<D, T, B, R> {
    /// Offsets from the timeout base, innermost first.
    pub fn saved_tags(&self) -> [(usize, u8); 3] {
        let stage = match self.read {
            SuspendedRead::Header(..) => 3,
            SuspendedRead::Body(..) => 5,
        };
        [(0x270, stage), (0x471, 3), (0x1ee, 5)]
    }

    /// Transfer the same resources back to the frame poller without cleanup.
    pub fn resume(mut self) -> (Receive, SuspendedRead<D, T, B>, R) {
        let (receive, release) = self.stream.0.take().expect("live stream");
        (receive, self.read, release)
    }
}

impl Receive {
    /// Consume a completed frame poll (inner state 1). On resumption the
    /// poller must first finish its read and transfer the owned frame here.
    /// The decoder borrows only the initialized bytes. Its error is converted
    /// while the frame is still live. Read errors already have the final type.
    /// Both paths retain the socket for the caller's next operation.
    pub fn finish<B, V, E, C>(
        self,
        frame: Result<B, E>,
        decode: impl FnOnce(&[u8], u64, u8, &'static str) -> Result<V, C>,
        convert: impl FnOnce(C) -> E,
    ) -> (Socket, Result<V, E>)
    where
        B: AsRef<[u8]>,
    {
        let result = frame.and_then(|bytes| {
            decode(
                bytes.as_ref(),
                self.limit,
                self.mode,
                "abci_stream recv greeting",
            )
            .map_err(convert)
        });
        (self.socket, result)
    }
}

pub mod header;
