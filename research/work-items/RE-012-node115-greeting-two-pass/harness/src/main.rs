//! Compile only. The two-pass encoder of the typed TcpGreeting write, #115 0x232b9b0
//! (bincode-fork encode_sized_value::<&TcpGreeting>), called from 0x27013e0.
//! No network operations.
//!
//! The greeting has the layout of net_utils::gossip::TcpGreeting (bool at +0,
//! BroadcastGroup tag at +1, zero-sized TcpId). Its encoder differs from
//! src/net-utils: #115 0x2cd8270 writes both tags as raw bytes without reading
//! the configuration, and 0x232b9b0 sizes every greeting as a constant 3 bytes
//! under any configuration, so the tags are written with write_u8 here.
use bincode_fork::{
    enc::encode_to_vec_sized_value, standard, Encode, EncodeError, EncoderImpl, Writer,
};
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BroadcastGroup {
    Default,
    SplitClientBlocks,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpId {
    Live,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpGreeting {
    pub send_abci: bool,
    pub broadcast_group: BroadcastGroup,
    pub id: TcpId,
}

impl Encode for BroadcastGroup {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_u8(match self {
            Self::Default => 0,
            Self::SplitClientBlocks => 1,
        })
    }
}

impl Encode for TcpId {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        match self {
            Self::Live => encoder.write_u8(0),
        }
    }
}

impl Encode for TcpGreeting {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        self.send_abci.encode(encoder)?;
        self.broadcast_group.encode(encoder)?;
        self.id.encode(encoder)
    }
}

/// The typed write at 0x2701491 passes the greeting reference and the standard configuration.
#[inline(never)]
fn encode_greeting(greeting: &TcpGreeting) -> Result<Vec<u8>, EncodeError> {
    encode_to_vec_sized_value(greeting, standard())
}

fn main() {
    let greeting = TcpGreeting {
        send_abci: black_box(true),
        broadcast_group: BroadcastGroup::Default,
        id: TcpId::Live,
    };
    black_box(encode_greeting(black_box(&greeting)).ok());
}
