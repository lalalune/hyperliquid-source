//! Clean-room model for the RE-012 dec24 wave 6 windows of node #115 (issue #3927).
//! Compiled and compared only. Field names are from #115 strings; type names other than those are ours.
#![allow(dead_code)]
use chrono::NaiveDateTime;
use serde::{Serialize, Serializer};
use std::hint::black_box;
use std::sync::Arc;

mod jem_shim;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

pub struct Hash(pub [u8; 32]);
impl Serialize for Hash {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 66], &self.0, s)
    }
}
pub struct Address(pub [u8; 20]);
impl Serialize for Address {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s)
    }
}
/// Element types of the two lists; their real fields are not modelled.
#[derive(Serialize)]
pub struct Bundle([u64; 5]);
#[derive(Serialize)]
pub struct Reply([u64; 7]);
pub struct Replies(Vec<Reply>);
impl Serialize for Replies {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { rows(&self.0, s) }
}
#[inline(never)]
fn rows<S: Serializer>(v: &[Reply], s: S) -> Result<S::Ok, S::Error> { s.collect_seq(v) }
#[derive(Serialize)]
pub struct Hardfork { version: u64, round: Round }
#[derive(Serialize)]
pub struct Round(u64);
#[derive(Serialize)]
pub enum Resps { Full(Replies), Hash(Hash) }
#[derive(Serialize)]
pub struct Block {
    time: NaiveDateTime,
    signed_action_bundles: Vec<Bundle>,
    round: Round,
    parent_round: Round,
    hardfork: Hardfork,
    proposer: Address,
}
#[derive(Serialize)]
pub struct Message { abci_block: Block, resps: Option<Resps>, height: u64 }

/// Byte buffer that reports a failed reservation as an I/O error.
#[derive(Default)]
pub struct Buffer(Vec<u8>);
impl std::io::Write for Buffer {
    #[inline]
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> { self.write_all(b)?; Ok(b.len()) }
    #[inline]
    fn write_all(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.0.try_reserve(b.len()).map_err(|_| std::io::ErrorKind::OutOfMemory)?;
        self.0.extend_from_slice(b);
        Ok(())
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

#[inline(never)]
pub fn stream_msg(m: &Message) -> Arc<Vec<u8>> {
    let mut b = Buffer::default();
    m.serialize(&mut rmp_serde::Serializer::new(&mut b).with_struct_map()).unwrap();
    Arc::new(b.0)
}
/// Second user of the hardfork and proposer field writers, so that they stay out of line.
#[derive(Serialize)]
pub struct Context { hardfork: Hardfork, proposer: Address, time: NaiveDateTime, prev_time: NaiveDateTime, bundles: Vec<Bundle>, replies: Replies }
#[inline(never)]
pub fn context(m: &Context) -> Arc<Vec<u8>> {
    let mut b = Buffer::default();
    m.serialize(&mut rmp_serde::Serializer::new(&mut b).with_struct_map()).unwrap();
    Arc::new(b.0)
}
type Named<'a> = rmp_serde::Serializer<&'a mut Buffer, rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>>;
fn main() { black_box((Message::serialize::<&mut Named> as fn(&_, _) -> _, stream_msg as fn(&_) -> _, context as fn(&_) -> _)); }
