use crate::check::verify_chain;
use crate::lock::Lock;
use base::{lu::Short, *};
use critical::{report, Options};
use net_utils::channel::Sender;
use parking_lot::Mutex;
use std::sync::Arc;

pub enum Fail {
    Stream(Error),
    F46,
    F47,
    F48,
    F49,
    F50,
    F51,
    F52,
    F53,
    F54,
    F55,
    F56,
    F57,
    F58,
    F59,
    F60,
    F61,
    F62,
    F63,
    F64,
    F65,
    F66,
    F67,
}

pub struct Batch { blocks: Vec<Signed>, round: CommittedRound }
pub struct Waiting { batch: Batch, limit: Round }

#[repr(C)]
pub struct Stream { a: [u64; 25], sender: Sender<Event>, state: Arc<Mutex<State>>, config: Arc<Lock>, b: [u64; 2], last_send_round: Round }

macro_rules! crit { ($($t:tt)*) => {{ let mut options = Options::default(); options.f0 = true; report(options, format_args!($($t)*)) }} }
impl Stream {
    #[inline(never)]
    pub fn apply(&mut self, batch: Batch) -> Result<Option<Waiting>, Fail> {
        let Batch { blocks, round: committed_round } = batch;
        if committed_round > self.last_send_round {
            crit!("{} @@ [committed_round: {:?}] @ [self.last_send_round: {:?}]", Short(format_args!("failed to verify client block batch: bad commit proof")), Short(&committed_round), Short(&self.last_send_round));
            return Err(Fail::Stream(Error::E30));
        }
        let fraction = self.config.read("nv_override_fraction");
        let mut state = self.state.lock();
        if let Some(fraction) = fraction {
            state.lower_fraction(fraction);
        }
        if let Some(limit) = state.over(&committed_round) { return Ok(Some(Waiting { batch: Batch { blocks, round: committed_round }, limit })); }
        let blocks = verify_chain(blocks, self.last_send_round, state.keys());
        drop(state);
        let blocks = blocks.map_err(|e| {
            crit!("{}", Short(format_args!("failed to verify client block batch: {}", e)));
            Fail::Stream(e)
        })?;
        for block in blocks {
            let round = next(block.block.round());
            if let Err(e) = self.sender.send(Event::Block(block)) {
                base::warn!("client block send failed: {}", e);
                return Err(Fail::F57);
            }
            self.last_send_round = round;
        }
        Ok(None)
    }
}
