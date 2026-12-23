//! #115's synchronous replay receiver at 0x5ab6df0. This queue is
//! downstream of NV verification, separate from the lossy wire reader.

use super::{ReplayDriver, ReplayInput, ReplayWorker, ReplayWorkerError};
use crate::{
    SharedStreamMsg,
    gossip_rpc::{GossipRpc, wire::Client},
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    mpsc,
};
use std::time::Duration;

#[derive(Default)]
struct Meter {
    pending: AtomicUsize,
    closed: AtomicBool,
}

/// The two send sites at 0x5a819e7 and 0x5a889db share one FIFO.
#[derive(Clone)]
pub struct ReplaySender {
    tx: mpsc::Sender<ReplayInput>,
    meter: Arc<Meter>,
}

pub struct ReplayInbox {
    rx: mpsc::Receiver<ReplayInput>,
    meter: Arc<Meter>,
}

impl ReplayInbox {
    /// Use an unbounded queue with one blocking reader. A last-sender
    /// close follows all previously accepted transactions and blocks.
    pub fn channel() -> (ReplaySender, Self) {
        let (tx, rx) = mpsc::channel();
        let meter = Arc::new(Meter::default());
        (
            ReplaySender {
                tx,
                meter: meter.clone(),
            },
            Self { rx, meter },
        )
    }

    /// Includes a publication in progress. The counter belongs to the
    /// second owner of the descriptor, independent of queue capacity.
    pub fn pending(&self) -> usize {
        self.meter.pending.load(Relaxed)
    }

    /// 0x5ab71ad decrements only on an item. Empty while connected waits.
    pub fn blocking_recv(&mut self) -> Option<ReplayInput> {
        let input = self.rx.recv().ok()?;
        self.meter.pending.fetch_sub(1, Relaxed);
        Some(input)
    }

    /// The same, for a worker with other work to do between inputs.
    pub fn recv_timeout(&mut self, timeout: Duration) -> Result<ReplayInput, mpsc::RecvTimeoutError> {
        let input = self.rx.recv_timeout(timeout)?;
        self.meter.pending.fetch_sub(1, Relaxed);
        Ok(input)
    }
}

impl Drop for ReplayInbox {
    fn drop(&mut self) {
        self.meter.closed.store(true, Relaxed);
    }
}

impl ReplaySender {
    /// NV checks receiver closure before waiting for execution. A concurrent
    /// close can still reject the subsequent send.
    pub fn is_closed(&self) -> bool {
        self.meter.closed.load(Relaxed)
    }

    pub fn send(&self, block: Client) -> bool {
        self.publish(ReplayInput::Block(Box::new(block)))
    }

    pub fn send_tx(&self, tx: SharedStreamMsg) -> bool {
        self.publish(ReplayInput::Tx(tx))
    }

    fn publish(&self, input: ReplayInput) -> bool {
        self.meter.pending.fetch_add(1, Relaxed);
        if self.is_closed() {
            drop(input);
        } else {
            match self.tx.send(input) {
                Ok(()) => return true,
                Err(rejected) => drop(rejected),
            }
        }
        // Both closed arms drop the pair before undoing the count.
        self.meter.pending.fetch_sub(1, Relaxed);
        false
    }
}

impl ReplayWorker {
    /// 0x5a6e318..0x5a6e335 and 0x5a70087. Run on a blocking worker.
    /// A terminal error releases the receiver and all unread owners.
    pub fn run(
        &mut self,
        mut inbox: ReplayInbox,
        rpc: &mut GossipRpc,
        driver: &mut impl ReplayDriver,
    ) -> Result<(), ReplayWorkerError> {
        while let Some(input) = inbox.blocking_recv() {
            self.receive(input, rpc, driver)?;
        }
        Ok(())
    }
}
