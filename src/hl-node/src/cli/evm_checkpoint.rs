//! The startup path at 0x2ad7140 receives a plain RocksDB, before the
//! restored state opens any live shards. See RE-009-i3910-native-receipt.
use super::{CatchUpPeers, CatchUpRequest};
use crate::gossip::NativeEvmCheckpointStore;
use net_utils::{AbciStreamGreeting, read_bincode_frame, write_bincode_frame};
use node_runtime::connections::{AdmittedState, TryGossipStateRestore};
use node_runtime::{
    EvmCheckpointHome, GossipStateRestore, NodeError, RestoredGossipState, StateQuorum, StateVote,
};
use node115_abci::abci_hash::ReductionNode;
use node115_db::db_home::{CheckpointCandidate, DbHome, Staging};
use std::{
    io::{Read, Write},
    net::SocketAddrV4,
    time::Duration,
};

mod named;
pub use named::NativeNamedState;

// Receipt ignores a failed marker write. The native join independently
// selects the exact completed height after decoding and checking the height,
// before it calls the builder (0x5646a09..0x5646ba2).
fn select(home: &EvmCheckpointHome, height: u64) -> CheckpointCandidate {
    let db = DbHome::new(home.0.as_ref()).expect("validated native receipt home");
    // 0x5646a41 -> 0x5646f73 unwraps None (gossip_config.rs:439:81).
    // Either regular completion marker admits the canonical height.
    db.find_checkpoint_at(height).unwrap()
}

struct NativeRestore<'a, R>(&'a mut R);

impl<R: GossipStateRestore> GossipStateRestore for NativeRestore<'_, R> {
    type Decoded = R::Decoded;
    type State = R::State;

    fn decode(serialized: &[u8]) -> Option<(u64, Self::Decoded)> {
        R::decode(serialized)
    }

    fn build(
        &mut self,
        decoded: Self::Decoded,
        home: &EvmCheckpointHome,
        height: u64,
    ) -> (node_runtime::Chain, Self::State) {
        let selected = select(home, height);
        self.0.build(decoded, home, selected.height)
    }

    fn capture(&mut self, state: &Self::State) -> ReductionNode {
        self.0.capture(state)
    }
}

impl CatchUpPeers<'_> {
    pub(super) fn admitted_stream<Continuation>(
        &mut self,
        random_word: impl FnMut() -> u64,
        exchange: impl FnOnce(CatchUpRequest) -> Result<(AbciStreamGreeting, Continuation), NodeError>,
        quorum: impl FnMut(&StateVote, StateQuorum<'_>) -> bool,
    ) -> Option<Result<(AdmittedState, Continuation), NodeError>> {
        let request = self.next_request(random_word)?;
        Some(exchange(request).and_then(|(reply, read)| {
            let admitted = EvmCheckpointHome::admit_state_reply(reply, quorum)?;
            Ok((admitted, read))
        }))
    }

    /// Use the height admitted by this peer's greeting to scope replacement,
    /// receipt and error cleanup. The connector supplies one unbuffered
    /// duplex stream with the given deadline. Send the greeting and read
    /// its reply and all checkpoint pages on that same connection.
    pub fn restore_state_native<R, Stream>(
        &mut self,
        random_word: impl FnMut() -> u64,
        connect: impl FnOnce(SocketAddrV4, Duration) -> Result<Stream, NodeError>,
        quorum: impl FnMut(&StateVote, StateQuorum<'_>) -> bool,
        home: &EvmCheckpointHome,
        staging: Staging,
        restore: &mut R,
    ) -> Option<Result<RestoredGossipState<R::State>, NodeError>>
    where
        R: GossipStateRestore,
        Stream: Read + Write,
    {
        self.restore_native(random_word, connect, quorum, || {
            Ok((
                EvmCheckpointHome(home.0.clone()),
                staging,
                NativeRestore(restore),
            ))
        })
    }

    fn restore_native<R, Stream>(
        &mut self,
        random_word: impl FnMut() -> u64,
        connect: impl FnOnce(SocketAddrV4, Duration) -> Result<Stream, NodeError>,
        quorum: impl FnMut(&StateVote, StateQuorum<'_>) -> bool,
        prepare: impl FnOnce() -> Result<(EvmCheckpointHome, Staging, R), NodeError>,
    ) -> Option<Result<RestoredGossipState<R::State>, NodeError>>
    where
        R: TryGossipStateRestore,
        Stream: Read + Write,
    {
        let stream = self.admitted_stream(
            random_word,
            |request| {
                let mut connection = connect(request.peer, request.timeout)?;
                write_bincode_frame(&mut connection, request.greeting, request.peer.port())
                    .map_err(|e| NodeError::Gossip(e.to_string()))?;
                // The state request selects the larger greeting limit for both
                // 0x2b68784 (framing) and 0x2b68885 (bincode).
                let limit = request.reply_limit;
                let reply = read_bincode_frame(&mut connection, limit, limit, Some(limit))
                    .map_err(|e| NodeError::Gossip(e.to_string()))?;
                Ok((reply, connection))
            },
            quorum,
        )?;
        Some(stream.and_then(|(admitted, mut read)| {
            let (home, staging, mut restore) = prepare()?;
            let mut store = NativeEvmCheckpointStore::for_height(&home, admitted.height, staging)
                .map_err(|e| NodeError::EvmKvsRead(e.to_string()))?;
            // 0x2ad93a3 and 0x2ad94f8 apply the page limit to framing and
            // decoding on this same connection. Stop at the Done frame.
            home.restore_admitted(
                admitted,
                |limit| {
                    read_bincode_frame(&mut read, limit, limit, Some(limit))
                        .map_err(|e| e.to_string())
                },
                self.config.chain,
                &mut store,
                &mut restore,
            )
        }))
    }
}
