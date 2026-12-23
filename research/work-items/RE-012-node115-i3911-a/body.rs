//! Raw frame body after header admission. A host owns the active timer and input.
use node115_owned_tcp_receive::{Event, InitError, Outcome, Receiver};
use node115_tcp_frame_plan::Header;
use std::task::Poll;
use std::time::Duration;

pub trait Host {
    type Error;
    fn arm(&mut self, duration: Duration);
    fn poll_elapsed(&mut self) -> Poll<()>;
    fn progress(&mut self, received: u64, total: u64);
    // The returned slice borrows the host and must fit the offered interval.
    fn read(&mut self, remaining: usize) -> Poll<Result<&[u8], Self::Error>>;
}

pub struct Body {
    rx: Receiver,
    length: u64,
    armed: bool,
    pub requested: u64,
}

impl Body {
    pub fn raw(length: u32, limit: u64) -> Result<Self, InitError> {
        Ok(Self {
            rx: Receiver::new(
                Header {
                    payload_len: length,
                    flag: 0,
                },
                limit,
            )?,
            length: length.into(),
            armed: false,
            requested: 0,
        })
    }

    pub fn poll<H: Host>(&mut self, host: &mut H) -> Poll<Outcome<H::Error>> {
        while self.rx.is_live() && self.rx.chunk_remaining() != 0 {
            let left = self.rx.chunk_remaining();
            if !self.armed {
                host.arm(Duration::from_secs(20));
                self.requested += left;
                self.armed = true;
            }
            let event = match host.read(left as usize) {
                Poll::Ready(Ok(slice)) => Event::Bytes(slice),
                Poll::Ready(Err(e)) => Event::Error(e),
                Poll::Pending => {
                    self.rx.step::<H::Error>(Event::Pending);
                    return host.poll_elapsed().map(|_| self.rx.step(Event::Timeout));
                }
            };
            let completed = self.rx.outer_completed();
            let result = self.rx.step(event);
            let now = self.rx.outer_completed();
            if now != completed {
                self.armed = false;
                if now >= node115_tcp_frame_plan::CHUNK_BYTES {
                    host.progress(now, self.length);
                }
            }
            if !matches!(result, Outcome::Progress) {
                return Poll::Ready(result);
            }
        }
        // Empty or previously consumed frame.
        Poll::Ready(self.rx.step(Event::Bytes(&[])))
    }
}
