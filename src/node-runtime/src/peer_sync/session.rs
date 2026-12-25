//! #115 nv_stream_forward_client_blocks, after the live greeting.
//! 0x5a806f0 reads a ClientBlockWireOrTx prefix. The receiver consumes
//! its selected pair at 0x5a87294.

use super::{MempoolTx, NvReplay, NvStream, ReplaySpanExit};
use crate::{
    SharedStreamMsg,
    gossip_rpc::{
        normalize_block,
        wire::{
            Error, FrameError, ReplayError, ReplayPayload, decode_replay_frame,
            replay_parent_projection,
        },
    },
};
use bincode_fork::{
    AllowedEnumVariants, Decode, DecodeError, DecoderImpl, IntegerType, Limit, Reader,
    wire_compat::{
        signed_scalar::DecodeError as Signed, u32_varint::ReadError as U32,
        u64_reader_state::Error as U64,
    },
};
use net_utils::{FramedTcpStream, TcpError};
use node115_nested_certificate_decision::keccak::keccak256;
use node115_rpc_store_fifo::Store;

/// 0x5a80918 supplies this bound to framing, decompression and the decoder.
pub(super) const MESSAGE_LIMIT: u64 = 10_000_000;

fn variant(type_name: &'static str, found: u32) -> DecodeError {
    DecodeError::UnexpectedVariant {
        type_name,
        found,
        allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
    }
}

fn frame_error(error: FrameError) -> DecodeError {
    let error = match error {
        FrameError::InvalidBytesLength => return DecodeError::InvalidBytesLength,
        FrameError::InvalidOption { type_name, found } => return variant(type_name, found.into()),
        FrameError::Replay(ReplayError::InvalidTag(tag)) => {
            return variant("ClientBlockWireOrTx", tag);
        }
        FrameError::Replay(ReplayError::Decode(error)) => error,
    };
    let integer = |raw| IntegerType::from_raw(raw).unwrap_or(IntegerType::Reserved);
    match error {
        Error::U64(U64::Limit) | Error::U32(U32::Limit) => DecodeError::LimitExceeded,
        Error::U64(U64::UnexpectedEnd { additional })
        | Error::U32(U32::UnexpectedEnd { additional }) => DecodeError::UnexpectedEnd {
            additional: additional as usize,
        },
        Error::Signed(Signed::Shortfall { additional }) | Error::UnexpectedEnd { additional } => {
            DecodeError::UnexpectedEnd { additional }
        }
        Error::U64(U64::Invalid {
            expected_raw,
            found_raw,
        })
        | Error::Signed(Signed::UnexpectedType {
            expected: expected_raw,
            actual: found_raw,
        }) => DecodeError::InvalidIntegerType {
            expected: integer(expected_raw),
            found: integer(found_raw),
        },
        Error::U32(U32::Invalid { found_raw }) => DecodeError::InvalidIntegerType {
            expected: IntegerType::U32,
            found: integer(found_raw),
        },
        Error::InvalidOption(v) => variant("Option", v.into()),
        Error::InvalidParentTag(v) => variant("BlockParent", v),
        Error::InvalidTimestamp {
            seconds,
            nanoseconds,
        } => DecodeError::OtherString(format!("invalid time secs={seconds} nsecs={nanoseconds}")),
        Error::LengthDoesNotFitMemory | Error::AllocationFailed => {
            DecodeError::Other("NV block allocation failed")
        }
    }
}

/// One typed frame returned by the live reader at 0x5a80de7.
/// Certificate votes are in signer order with the last vote per signer.
pub struct NvWireMessage(pub ReplayPayload);

impl Decode for NvWireMessage {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        // recv_limited_bincode provides one full, already decompressed slice.
        let mut rest = decoder
            .reader()
            .peek_slice()
            .ok_or(DecodeError::Other("NV decoding requires a complete frame"))?;
        let len = rest.len();
        let (limit, mut charged, is_limited) = match decoder.config().limit {
            Limit::Bytes(limit) => (limit, decoder.bytes_read(), true),
            Limit::NoLimit => (u64::MAX, 0, false),
        };
        let result = decode_replay_frame(&mut rest, limit, &mut charged);
        let consumed = len - rest.len();
        if !decoder.reader_mut().advance(consumed) {
            return Err(DecodeError::UnexpectedEnd {
                additional: consumed,
            });
        }
        if is_limited {
            let delta = charged.saturating_sub(decoder.bytes_read());
            let delta = usize::try_from(delta).map_err(|_| DecodeError::LimitExceeded)?;
            decoder.claim_bytes_read(delta)?;
        }
        result
            .map(|mut payload| {
                // All wire rows are charged above before the maps drop repeated signers.
                if let ReplayPayload::Block { block, .. } = &mut payload {
                    normalize_block(block);
                }
                Self(payload)
            })
            .map_err(frame_error)
    }
}

pub(super) fn read_payload(peer: &mut FramedTcpStream) -> Result<ReplayPayload, TcpError> {
    peer.recv_limited_bincode::<NvWireMessage>(MESSAGE_LIMIT)
        .map(|msg| msg.0)
}

#[derive(Debug)]
pub enum NvInputError {
    Frame(TcpError),
    /// The assertion at node/src/nv_stream.rs:237 precedes the old-round check.
    Hardfork {
        incoming: [u64; 2],
        expected: [u64; 2],
    },
    Span(ReplaySpanExit),
}

/// A successful transaction input has already updated the per-peer cache.
/// The block continuation borrows the receiver until its gap is resolved.
#[must_use]
pub enum NvInput<'a> {
    Transaction { hash: [u8; 32], sent: bool },
    Block(NvReplay<'a>),
}

pub struct NvSession<'a> {
    stream: &'a mut NvStream,
    expected: [u64; 2],
    transactions: Store<SharedStreamMsg>,
}

impl<'a> NvSession<'a> {
    pub(super) fn new(stream: &'a mut NvStream, expected: [u64; 2]) -> Self {
        Self {
            stream,
            expected,
            transactions: Store::default(),
        }
    }

    /// Read the next completed frame from the connection returned by
    /// NvStreamCandidates::attempt_live. The caller owns the read deadline.
    pub fn receive(
        &mut self,
        peer: &mut FramedTcpStream,
        send_tx: impl FnOnce(SharedStreamMsg) -> bool,
    ) -> Result<NvInput<'_>, NvInputError> {
        let payload = read_payload(peer).map_err(NvInputError::Frame)?;
        self.accept(payload, send_tx)
    }

    /// Consume one decoded broadcast slot. Callers can separate the
    /// socket reader from the receiver, as the #115 producer does.
    pub fn accept(
        &mut self,
        payload: ReplayPayload,
        send_tx: impl FnOnce(SharedStreamMsg) -> bool,
    ) -> Result<NvInput<'_>, NvInputError> {
        self.accept_with(payload, &mut (), |_, _| {}, |_, tx| send_tx(tx))
    }

    pub(super) fn accept_with<I>(
        &mut self,
        payload: ReplayPayload,
        io: &mut I,
        record: impl FnOnce(&mut I, MempoolTx<'_>),
        send_tx: impl FnOnce(&mut I, SharedStreamMsg) -> bool,
    ) -> Result<NvInput<'_>, NvInputError> {
        match payload {
            ReplayPayload::Tx(bytes) => {
                let hash = keccak256(&bytes);
                // 0x5a887cc..0x5a88954 rejoins the cache path on decode
                // failure, even if an earlier action in this bundle parsed.
                record(
                    io,
                    MempoolTx {
                        hash,
                        bytes: &bytes,
                    },
                );
                let tx = SharedStreamMsg::from_bytes(bytes);
                // 0x5a88977 precedes the closed-queue test. A replacement
                // keeps its original FIFO position. Both paths still yield.
                self.transactions.insert(hash, tx.clone());
                Ok(NvInput::Transaction {
                    hash,
                    sent: send_tx(io, tx),
                })
            }
            ReplayPayload::Block { block, attachments } => {
                let incoming = replay_parent_projection(&block.header.parent).comparison_words;
                if incoming != self.expected {
                    return Err(NvInputError::Hardfork {
                        incoming,
                        expected: self.expected,
                    });
                }
                let values = self.transactions.values();
                self.stream
                    .replay_block(block, attachments, |hash| {
                        values.get(hash).map(|tx| tx.as_bytes().to_vec())
                    })
                    .map(NvInput::Block)
                    .map_err(NvInputError::Span)
            }
        }
    }
}
