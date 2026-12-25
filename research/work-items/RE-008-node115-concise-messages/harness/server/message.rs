use crate::codec::{encode, EncodeError};
use std::{hint::black_box, sync::Arc, time::Instant};
use tiny_keccak::{Hasher, Keccak};
use types::*;

pub struct Signed<T> { pub body: T, pub signature: Signature }
pub struct Vote { pub words: [u64; 21], pub validator: Address }
pub struct Timeout { pub high_qc: Qc, pub hardfork: Hardfork, pub round: u64, pub validator: Address }
#[derive(Clone, Copy)]
pub struct Beat { pub words: [u64; 12] }
#[repr(C)]
pub struct Ack { pub words: [u64; 7], pub validator: Address }
#[derive(Clone, Copy)]
pub struct Request { pub words: [u64; 5] }
pub type Tx = Arc<Vec<u8>>;
pub struct Certified { pub block: Signed<Block>, pub child: Option<Signed<Block>> }
pub struct Batches { pub time: u64, pub rows: Vec<(Hash, Tx)> }
pub struct Bundle { pub block: Arc<Certified>, pub batches: Arc<Batches> }
#[repr(C)]
pub struct Row { pub words: [u64; 50], pub hash: Hash }

#[repr(C)]
pub struct SignedAck { pub signature: Signature, pub ack: Ack }
pub enum Msg { Tx(Tx), Tc(Tc), Block(Signed<Block>), Vote(Signed<Vote>), Timeout(Signed<Timeout>), Beat(Beat), Ack(SignedAck) }
pub struct From { pub msg: Msg, pub sender: Address }
pub enum InMsg { Msg(Box<From>), Tx(Tx), Response { rows: Vec<Row>, request: Request }, Failed(Request) }
pub enum OutMsg { Block(Signed<Block>), Bundle(Bundle), Vote(Signed<Vote>), Timeout(Signed<Timeout>), Tc(Tc), Beat(Beat), Ack(SignedAck), Tx(Tx), Request(Request) }

pub struct TimeoutConcise { pub validator: Address, pub hardfork: Hardfork, pub round: u64, pub high_qc_round: u64 }
pub enum MsgConcise<'a> { Tx(Hash), Block(BlockConcise<'a>), Vote(&'a Vote), Timeout(TimeoutConcise), Tc(TcConcise), Beat(&'a Beat), Ack(&'a Ack) }
pub struct RowsConcise { pub n: usize, pub last: Option<Hash> }
pub enum InMsgConcise<'a> { Msg { sender: Address, msg: MsgConcise<'a> }, Tx(Hash), Response { request: Request, rows: RowsConcise }, Failed(Request) }
pub struct BundleConcise { pub time: Time, pub batches: Vec<Hash>, pub round: u64, pub n_bytes: usize, pub n_tx_bytes: u64 }
pub struct VoteConcise<'a> { pub validator: Address, pub vote: &'a Vote }
pub struct AckConcise<'a> { pub validator: Address, pub ack: &'a Ack }
pub enum OutMsgConcise<'a> { Block(BlockConcise<'a>), Bundle(BundleConcise), Vote(VoteConcise<'a>), Timeout(TimeoutConcise), Tc(TcConcise), Beat(&'a Beat), Ack(AckConcise<'a>), Tx(Hash), Request(Request) }

fn keccak(data: &[u8]) -> Hash {
    let mut out = [0; 32];
    let mut hasher = Keccak::v256();
    hasher.update(data);
    hasher.finalize(&mut out);
    Hash(out)
}
impl Timeout {
    fn concise(&self) -> TimeoutConcise { TimeoutConcise { validator: self.validator, hardfork: self.hardfork, round: self.round, high_qc_round: self.high_qc.round } }
}
impl Msg {
    fn concise(&self) -> MsgConcise<'_> {
        match self {
            Msg::Tx(tx) => MsgConcise::Tx(keccak(tx)),
            Msg::Block(block) => MsgConcise::Block(block.body.concise()),
            Msg::Vote(vote) => MsgConcise::Vote(&vote.body),
            Msg::Timeout(timeout) => MsgConcise::Timeout(timeout.body.concise()),
            Msg::Tc(tc) => MsgConcise::Tc(tc.concise()),
            Msg::Beat(beat) => MsgConcise::Beat(beat),
            Msg::Ack(signed) => MsgConcise::Ack(&signed.ack),
        }
    }
}
impl InMsg {
    #[inline(never)]
    pub fn concise(&self) -> InMsgConcise<'_> {
        match self {
            InMsg::Msg(from) => InMsgConcise::Msg { sender: from.sender, msg: from.msg.concise() },
            InMsg::Tx(tx) => InMsgConcise::Tx(keccak(tx)),
            InMsg::Response { rows, request } => InMsgConcise::Response { request: *request, rows: RowsConcise { n: rows.len(), last: rows.last().map(|row| row.hash) } },
            InMsg::Failed(request) => InMsgConcise::Failed(*request),
        }
    }
}
fn encoded(bundle: &Bundle) -> Vec<u8> {
    let start = Instant::now();
    let encoded = encode(bundle, None);
    let _ = start.elapsed();
    match encoded { Ok(bytes) => bytes, Err(_error) => Vec::new() }
}
impl Bundle {
    fn n_tx_bytes(&self) -> u64 {
        let mut n = 0u64;
        for (_, tx) in self.batches.rows.iter() {
            let size = 32 + tx.len() as u64;
            let (sum, over) = n.overflowing_add(size);
            n = if over { n.saturating_add(size) } else { sum };
        }
        n
    }
}
impl OutMsg {
    fn validator(&self) -> Address { match self { OutMsg::Vote(vote) => vote.body.validator, OutMsg::Ack(signed) => signed.ack.validator, _ => unreachable!() } }
    #[inline(never)]
    pub fn concise(&self) -> OutMsgConcise<'_> {
        match self {
            OutMsg::Block(block) => OutMsgConcise::Block(block.body.concise()),
            OutMsg::Bundle(bundle) => {
                let block = &bundle.block.block.body;
                OutMsgConcise::Bundle(BundleConcise {
                    round: block.round(),
                    time: block.time,
                    batches: bundle.batches.rows.iter().map(|(hash, _)| *hash).collect(),
                    n_bytes: encoded(bundle).len(),
                    n_tx_bytes: bundle.n_tx_bytes(),
                })
            }
            OutMsg::Vote(vote) => OutMsgConcise::Vote(VoteConcise { validator: self.validator(), vote: &vote.body }),
            OutMsg::Timeout(timeout) => OutMsgConcise::Timeout(timeout.body.concise()),
            OutMsg::Tc(tc) => OutMsgConcise::Tc(tc.concise()),
            OutMsg::Beat(beat) => OutMsgConcise::Beat(beat),
            OutMsg::Ack(signed) => OutMsgConcise::Ack(AckConcise { validator: self.validator(), ack: &signed.ack }),
            OutMsg::Tx(tx) => OutMsgConcise::Tx(keccak(tx)),
            OutMsg::Request(request) => OutMsgConcise::Request(*request),
        }
    }
}
const _: () = {
    assert!(size_of::<Msg>() == 0x178 && size_of::<Row>() == 0x1b0 && size_of::<InMsgConcise>() == 0x110 && size_of::<MsgConcise>() == 0xf8 && size_of::<OutMsgConcise>() == 0xf8);
};
/// Another user of two drop functions, so that they stay out of line.
#[inline(never)]
fn discard_errors(error: std::io::Error, other: EncodeError, again: std::io::Error) { drop((error, again)); drop(other) }
/// Another caller of the encoder, with a limit.
#[inline(never)]
fn limited(bundle: &Bundle, limit: usize) -> usize { encode(bundle, Some(limit)).map_or(0, |bytes| bytes.len()) }
pub fn keep() { black_box([InMsg::concise as *const (), OutMsg::concise as *const (), discard_errors as *const (), limited as *const ()]); }
