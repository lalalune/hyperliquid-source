//! #115 non-validator stream, from the decoded Client pair to execution.
//! 0x5a897e0 polls the append helper and, for a completed batch, the waiter.

use node115_base::time::NaiveDateTime;
use node115_certificate_caller::Decision;
use node115_nested_certificate_decision::{Context, history::StakeHistory};
use std::{mem, sync::Mutex, time::Duration};

use crate::{
    NodeError,
    gossip_rpc::wire::{Client, replay_parent_projection, replay_retained_parent_link},
};

use super::ClientBatchError;

/// The fields shared by the execution worker and the batch verifier.
pub struct NvExecution<P> {
    pub context: Context,
    pub history: StakeHistory,
    pub proposers: P,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutionWait {
    pub committed_round: u64,
    pub final_until: u64,
    pub last_send_round: u64,
    pub batch_len: usize,
}

/// The receiver may close before polling or between two publications.
/// A wait returns when the timer is ready. No execution lock is held
/// during the timer, reporting or queue operations.
pub trait NvStreamIo {
    fn now(&mut self) -> NaiveDateTime;
    fn closed(&mut self) -> bool;
    fn override_fraction(&mut self) -> Option<f64>;
    fn warn(&mut self, wait: ExecutionWait);
    fn wait(&mut self, delay: Duration);
    fn send(&mut self, client: Client) -> bool;
}

#[derive(Debug, Eq, PartialEq)]
pub enum NvStreamError<E> {
    Node(NodeError),
    Verification(ClientBatchError<E>),
}

#[derive(Debug)]
pub struct NvStream {
    last_send_round: u64,
    unconfirmed: Vec<Client>,
}

impl NvStream {
    pub fn new(last_send_round: u64) -> Self {
        Self {
            last_send_round,
            unconfirmed: Vec::new(),
        }
    }

    /// Start only after a successful live greeting. 0x5a860fa drops
    /// buffered pairs and 0x5a8614d resets the transaction cache while
    /// retaining the last round sent. The pair comes from startup state.
    pub fn start_session(&mut self, hardfork: [u64; 2]) -> super::NvSession<'_> {
        self.unconfirmed.clear();
        super::NvSession::new(self, hardfork)
    }

    pub fn last_send_round(&self) -> u64 {
        self.last_send_round
    }

    pub fn pending(&self) -> usize {
        self.unconfirmed.len()
    }

    /// Parent identity required at 0x5a895e3. A timeout may skip rounds.
    pub fn expected_parent(&self) -> u64 {
        self.unconfirmed.last().map_or(self.last_send_round, |row| {
            replay_parent_projection(&row.block.header.parent).successor
        })
    }

    /// Receive one decoded Client. A return value of zero means the stream
    /// is waiting for a commit proof. Verification must authenticate the
    /// whole batch using this execution snapshot before any row is sent.
    pub fn receive<P, E>(
        &mut self,
        client: Client,
        execution: &Mutex<NvExecution<P>>,
        io: &mut impl NvStreamIo,
        verify: impl FnOnce(&[Client], u64, &NvExecution<P>) -> Result<(), ClientBatchError<E>>,
    ) -> Result<usize, NvStreamError<E>> {
        use NvStreamError::{Node, Verification};
        let expected = self.expected_parent();
        let found = replay_retained_parent_link(&client.block.header.parent).identity;
        if found != expected {
            return Err(Node(NodeError::ClientBlockParentRound { expected, found }));
        }
        let Some(proof) = &client.block.commit_proof else {
            // 0x5a895f8 only checks the cap on the unconfirmed arm.
            if self.unconfirmed.len() >= 100 {
                return Err(Node(NodeError::Gossip(
                    "Too many unconfirmed blocks".into(),
                )));
            }
            self.unconfirmed.push(client);
            return Ok(0);
        };
        // +0x340 is the final QC's +0x40 field. Reset the source vector
        // before entering the wait loop, even if the receiver has closed.
        let committed_round = proof.quorum_certificate.fields[4];
        let mut batch = mem::take(&mut self.unconfirmed);
        batch.push(client);
        let batch_len = batch.len();
        let mut previous = io.now();
        let failed_send = || Node(NodeError::NvStreamClientBlockSend(String::new()));
        loop {
            if io.closed() {
                return Err(failed_send());
            }
            if committed_round > self.last_send_round {
                // Same consensus result byte (0x1e) as 0x4fae265.
                return Err(Verification(ClientBatchError::CommitProof(
                    Decision::BlockDigestMismatch,
                )));
            }
            let fraction = io.override_fraction();
            let mut state = execution
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if let Some(x) = fraction
                && x.is_finite()
                && x < f64::from_bits(state.context.quorum_fraction_bits)
            {
                state.context.quorum_fraction_bits = x.to_bits();
            }
            let final_until = state
                .history
                .base
                .saturating_add(2000)
                .max(state.history.execution.saturating_add(201));
            if committed_round < final_until {
                verify(&batch, self.last_send_round, &state).map_err(Verification)?;
                break;
            }
            drop(state);
            let now = io.now();
            let interval = Duration::from_secs(60);
            if previous < NaiveDateTime::MAX - interval && now > previous + interval {
                previous = now;
                io.warn(ExecutionWait {
                    committed_round,
                    final_until,
                    last_send_round: self.last_send_round,
                    batch_len,
                });
            }
            io.wait(Duration::from_millis(10));
        }
        for row in batch {
            let next = replay_parent_projection(&row.block.header.parent).successor;
            if !io.send(row) {
                return Err(failed_send());
            }
            self.last_send_round = next;
        }
        Ok(batch_len)
    }
}
