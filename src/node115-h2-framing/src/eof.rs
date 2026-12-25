//! Buffered EOF path shared by the two #115 framed readers.
//! Standalone extension of the pinned node115_h2_framing library.
use node115_h2_framing::{decode, h2_limits, Config, Decision, State, Status};

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Frame,
    End,
    BytesRemaining,
    DecodeError,
}

/// Start at the readable EOF dispatch. The caller removes decision.consumed
/// bytes after each step. Stop at End, which hands control back to the reader.
#[derive(Debug)]
pub struct BufferedEof {
    state: State,
    config: Config,
    error_latched: bool,
}

impl BufferedEof {
    pub fn new(maximum: u64, state: State) -> Option<Self> {
        Some(Self {
            config: h2_limits(maximum)?.0,
            state,
            error_latched: false,
        })
    }

    /// None for the decision means the error latch bypassed decoding.
    /// Requires an admitted H2 configuration and a reachable decoder state.
    pub fn step(&mut self, bytes: &[u8]) -> (Event, Option<Decision>) {
        if self.error_latched {
            self.error_latched = false;
            return (Event::End, None);
        }
        let decision = decode(self.config, self.state, bytes);
        self.state = decision.state;
        let event = match decision.status {
            Status::Frame => Event::Frame,
            Status::NeedMore if decision.consumed == bytes.len() as u64 => Event::End,
            Status::NeedMore => Event::BytesRemaining,
            Status::TooLong => Event::DecodeError,
            _ => unreachable!("outside H2 configuration bounds"),
        };
        self.error_latched = matches!(event, Event::DecodeError | Event::BytesRemaining);
        (event, Some(decision))
    }
}
