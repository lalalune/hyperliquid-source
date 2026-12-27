//! Node #115 node.rs:367, "node handle client blocks" at 0x5a6e1e0.
//! One delivered pair per call. The stream reader has already resolved
//! absent block attachments before handing this worker a Client.

use super::conversion::{ConversionCursor, ConversionOutcome, PreparedRecord};
use super::mempool::Fixed;
use crate::{
    SharedStreamMsg,
    connections::ReplayEncodeError,
    gossip_rpc::{
        GossipRpc,
        wire::{Client, ReplayPayload, replay_parent_projection, replay_retained_parent_link},
    },
    stream_msg::{AbciTimingInput, Date, ReplicaBlock, Time},
};
use net_utils::Hardfork;
use serde::{Serialize, Serializer};
use std::time::Duration;

pub enum ReplayInput {
    Tx(SharedStreamMsg),
    Block(Box<Client>),
}

/// The successful conversion at 0x4fad555 preserves the input attachment
/// key. It does not recompute the key from the decoded actions.
pub struct ReplayBundle<B> {
    pub key: [u8; 32],
    pub bundle: B,
}

// 0x531d660 and 0x5075db0 emit a pair, including for duplicate keys.
impl<B: Serialize> Serialize for ReplayBundle<B> {
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        (Fixed(self.key), &self.bundle).serialize(out)
    }
}

pub type ConvertedBlock<B> = ReplicaBlock<ReplayBundle<B>>;

pub struct AppliedBlock<R> {
    pub height: u64,
    pub responses: R,
    pub timing: AbciTimingInput,
    /// Returned byte at +0x20: the block gave the scheduled freeze height
    /// (`0x4fcb896`). The worker then waits for ever, and the process goes on.
    pub pause: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ArchiveResponses<'a, R> {
    Full(&'a R),
    Hash([u8; 32]),
    Absent,
}

/// External operations of the fast replay worker. The relay performs the
/// selector callbacks through ReplayConnections::relay. The application
/// consumes the selected rows and returns the unmodified pending block's
/// results. The slow channel may be closed without aborting this worker.
pub trait ReplayDriver {
    type Bundle;
    type Responses;

    fn relay(&mut self, payload: &ReplayPayload) -> Result<(), ReplayEncodeError>;
    fn decode_bundle(&mut self, bytes: &[u8]) -> Option<Self::Bundle>;
    fn begin_block(&mut self);
    fn apply(&mut self, block: &ConvertedBlock<Self::Bundle>) -> AppliedBlock<Self::Responses>;
    fn send_execution_state(&mut self);
    fn fingerprint(&mut self, responses: &Self::Responses) -> [u8; 32];
    fn publish_replica(
        &mut self,
        block: &ConvertedBlock<Self::Bundle>,
        height: u64,
        fingerprint: Option<[u8; 32]>,
    );
    fn archive(
        &mut self,
        block: &ConvertedBlock<Self::Bundle>,
        height: u64,
        responses: ArchiveResponses<'_, Self::Responses>,
    );
    fn finish_block(&mut self, timing: AbciTimingInput);
    fn send_slow(&mut self, block: ConvertedBlock<Self::Bundle>) -> bool;
    fn wait(&mut self, duration: Duration);
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReplayWorkerError {
    /// Terminal assertion at 0x5a70113, before retaining either owner.
    Parent {
        expected: u64,
        observed: u64,
    },
    Encode(ReplayEncodeError),
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReplayStep {
    Transaction,
    EmptySkipped,
    Applied { height: u64 },
}

pub struct ReplayWorker {
    rounds: ConversionCursor,
    full_responses: bool,
}

impl ReplayWorker {
    pub fn new(restored_round: u64, full_responses: bool) -> Self {
        Self {
            rounds: ConversionCursor::from_restored_round(restored_round),
            full_responses,
        }
    }

    pub fn expected_parent(&self) -> u64 {
        self.rounds.expected_identity()
    }

    pub fn last_converted_round(&self) -> u64 {
        self.rounds.cutoff()
    }

    /// The +0x710 selector is 1 on this continuation. The caller supplies
    /// the same RPC cache for all inputs and stops on a terminal error.
    pub fn receive(
        &mut self,
        input: ReplayInput,
        rpc: &mut GossipRpc,
        driver: &mut impl ReplayDriver,
    ) -> Result<ReplayStep, ReplayWorkerError> {
        use ReplayWorkerError::{Encode, Parent};
        let client = match input {
            ReplayInput::Tx(bytes) => {
                driver
                    .relay(&ReplayPayload::Tx(bytes.as_bytes().to_vec()))
                    .map_err(Encode)?;
                return Ok(ReplayStep::Transaction);
            }
            ReplayInput::Block(client) => *client,
        };
        let parent = &client.block.header.parent;
        let projection = replay_parent_projection(parent);
        let input = PreparedRecord {
            identity: replay_retained_parent_link(parent).identity,
            successor: projection.successor,
            attachment_count: client.attachments.len() as u64,
        };
        // Evaluate on a copy so a failed relay never commits the new rounds.
        let mut next = self.rounds;
        let outcome = next.observe(input);
        let converted = match outcome {
            ConversionOutcome::IdentityMismatch { expected, observed } => {
                return Err(Parent { expected, observed });
            }
            ConversionOutcome::EmptyRecordSkipped => None,
            ConversionOutcome::Converted { parent_round } => {
                let stamp = client.block.header.timestamp;
                let date = Date::new(
                    (stamp.packed_date as i32) >> 13,
                    ((stamp.packed_date >> 4) & 511) as u16,
                );
                let time = Time::new(stamp.second_of_day, stamp.nanoseconds);
                let time = date
                    .zip(time)
                    .ok_or(Encode(ReplayEncodeError::InvalidTimestamp))?;
                Some((parent_round, time))
            }
        };
        let payload = ReplayPayload::Block {
            block: Box::new(client.block),
            attachments: Some(client.attachments),
        };
        driver.relay(&payload).map_err(Encode)?;
        let ReplayPayload::Block {
            block,
            attachments: Some(attachments),
        } = payload
        else {
            unreachable!()
        };

        let mut pause = false;
        let step = if let Some((parent_round, time)) = converted {

            // 0x4fad390 tests the source count before filtering. A nonempty
            // source can reach apply with zero successful bundles.
            let signed_action_bundles = attachments
                .iter()
                .filter_map(|row| {
                    driver.decode_bundle(&row.bytes).map(|bundle| ReplayBundle {
                        key: row.hash,
                        bundle,
                    })
                })
                .collect();
            let [version, round] = projection.comparison_words;
            let converted = ReplicaBlock {
                time,
                signed_action_bundles,
                round: projection.successor,
                parent_round,
                hardfork: Hardfork { version, round },
                proposer: block.header.address,
            };
            driver.begin_block();
            let result = driver.apply(&converted);
            driver.send_execution_state();
            let height = result.height;
            let fingerprint = height
                .is_multiple_of(11)
                .then(|| driver.fingerprint(&result.responses));
            driver.publish_replica(&converted, height, fingerprint);
            let response = if self.full_responses {
                ArchiveResponses::Full(&result.responses)
            } else {
                fingerprint.map_or(ArchiveResponses::Absent, ArchiveResponses::Hash)
            };
            driver.archive(&converted, height, response);
            driver.finish_block(result.timing);
            // Both the full archive and local cleanup release the responses
            // before the slow-channel check at 0x5a6f9f9.
            drop(result.responses);
            let _ = driver.send_slow(converted);
            pause = result.pause;
            ReplayStep::Applied { height }
        } else {
            ReplayStep::EmptySkipped
        };
        self.rounds = next;
        rpc.retain_client(Client {
            block: *block,
            attachments,
        });
        if pause {
            driver.wait(Duration::from_secs(10_000_000_000));
        }
        Ok(step)
    }
}
