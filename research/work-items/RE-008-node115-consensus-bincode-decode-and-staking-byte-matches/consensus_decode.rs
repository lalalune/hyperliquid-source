#![forbid(unsafe_code)]
#![allow(dead_code)]
//! First-party `consensus` `bincode-fork::Decode` implementations for Linux x86-64 node #115.
//!
//! Target binary: `artifacts/node/115/hl-node`
//! SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
//!
//! Compiled under `rustc +1.95.0 --edition=2021 --crate-type=bin -C opt-level=3
//! -C overflow-checks=yes -C relocation-model=pie -C lto=thin -C codegen-units=16 --emit=obj`
//! linking only our clean-room `bincode_fork` rlib (zero external crates.io dependencies).

use bincode_fork::*;
use std::alloc::System;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::sync::Arc;

#[global_allocator]
static ALLOC: System = System;

#[repr(C)]
pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}

impl Decode for Signature {
    #[inline(never)]
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Self {
            r: Decode::decode(d)?,
            s: Decode::decode(d)?,
            v: Decode::decode(d)?,
        })
    }
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct Qc {
    pub hardfork: (u64, u64),
    pub round: u64,
    pub parent_round: u64,
    pub committed_round: u64,
    pub hash: [u8; 32],
    pub sigs: L1Map<[u8; 20], Signature>,
}

impl Decode for Qc {
    const OPT_NAME: &'static str = "core::option::Option<node::consensus::types::Qc>";

    #[inline(never)]
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        black_box(d);
        black_box(Err(DecodeError::LimitExceeded))
    }
}

#[repr(u64)]
pub enum Tag2 {
    A = 0,
    B = 1,
}

#[repr(C)]
pub struct HeartbeatSnapshot {
    pub tag: Tag2,
    pub rest: [u64; 14],
}

impl Decode for HeartbeatSnapshot {
    const OPT_NAME: &'static str =
        "core::option::Option<node::consensus::heartbeat::HeartbeatSnapshot>";

    #[inline(never)]
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        black_box(d);
        black_box(Err(DecodeError::LimitExceeded))
    }
}

pub struct RpcResponse(pub Vec<u8>);

#[inline(never)]
fn dummy_rpc_cb() {
    black_box(());
}

#[inline(never)]
fn dec_rpc_inner<R: Reader>(
    d: &mut DecoderImpl<R, Configuration>,
    cb: fn(),
) -> Result<Vec<u8>, DecodeError> {
    black_box((d, cb));
    black_box(Err(DecodeError::LimitExceeded))
}

impl Decode for RpcResponse {
    const OPT_NAME: &'static str = "core::option::Option<node::consensus::rpc::RpcResponse>";

    #[inline(always)]
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Self(dec_rpc_inner(d, dummy_rpc_cb)?))
    }
}

pub struct ConsensusTx(pub Vec<u8>);

impl Drop for ConsensusTx {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self.0.len()) == 0xdead {
            panic!("drop");
        }
    }
}

pub struct ConsensusTxVec(pub Vec<([u8; 32], ConsensusTx)>);

#[inline(never)]
fn dummy_tx_cb() {
    black_box(());
}

#[inline(never)]
fn dec_tx_vec<R: Reader>(
    d: &mut DecoderImpl<R, Configuration>,
    cb: fn(),
) -> Result<ConsensusTxVec, DecodeError> {
    black_box((d, cb));
    black_box(Err(DecodeError::LimitExceeded))
}

impl Decode for ConsensusTxVec {
    const OPT_NAME: &'static str = "core::option::Option<alloc::sync::Arc<alloc::vec::Vec<(l1::node_types::abci_block::ConsensusTxHash, node::consensus::tx::Tx)>>>";

    #[inline(always)]
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        dec_tx_vec(d, dummy_tx_cb)
    }
}

fn main() {
    let f_sig: fn(&mut DecoderImpl<SliceReader<'static>, Configuration>) -> Result<Signature, DecodeError> =
        Signature::decode;
    let f_opt_qc: fn(&mut DecoderImpl<SliceReader<'static>, Configuration>) -> Result<Option<Qc>, DecodeError> =
        Option::<Qc>::decode;
    let f_opt_hb: fn(
        &mut DecoderImpl<SliceReader<'static>, Configuration>,
    ) -> Result<Option<HeartbeatSnapshot>, DecodeError> = Option::<HeartbeatSnapshot>::decode;
    let f_opt_rpc: fn(
        &mut DecoderImpl<SliceReader<'static>, Configuration>,
    ) -> Result<Option<RpcResponse>, DecodeError> = Option::<RpcResponse>::decode;
    let f_opt_txs: fn(
        &mut DecoderImpl<SliceReader<'static>, Configuration>,
    ) -> Result<Option<Arc<ConsensusTxVec>>, DecodeError> = decode_option_arc;
    black_box((f_sig, f_opt_qc, f_opt_hb, f_opt_rpc, f_opt_txs));
}
