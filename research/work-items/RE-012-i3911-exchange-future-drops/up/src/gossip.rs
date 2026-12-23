//! Request and response shapes of the gossip RPC, reduced to what their users read.
use crate::codec::{Decode, DecodeError, Encode};
use std::sync::Arc;
#[derive(Clone, Copy, Debug)]
pub enum GossipRpcRequest { ClientBlocks { start_height: u64, end_height: u64 }, Peers, Status }
impl GossipRpcRequest {
    pub fn response_limit(&self) -> u64 {
        match *self {
            Self::Peers => 10_000,
            Self::Status => 120,
            Self::ClientBlocks { start_height, end_height } => {
                const MAX: u64 = 1_000_000_000;
                if start_height > end_height {
                    MAX
                } else {
                    let (bytes, overflow) = (end_height - start_height).saturating_add(1).overflowing_mul(10_000_000);
                    if overflow { u64::MAX } else { bytes }.min(MAX)
                }
            }
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub struct GossipStatus { pub heights: [u64; 2], pub hardfork: [u64; 2], pub round: Option<u64> }
#[derive(Clone, Copy, Debug)]
pub enum ClientBlocksError { PeerOnlyRequest, InvalidRange(u64, u64), RangeTooLarge, RateLimited, NoClientBlocks, RoundTooSmall(u64, u64), RoundTooLarge(u64, u64) }
#[derive(Debug)]
pub enum GossipRpcResponse { ClientBlocks(Result<Vec<Arc<[u8]>>, ClientBlocksError>), Peers(Vec<[u8; 4]>), Status(Option<GossipStatus>) }
impl Encode for GossipRpcRequest { fn encode(&self, out: &mut Vec<u8>) -> Result<(), u8> {
    match self { Self::ClientBlocks { start_height, end_height } => { out.push(0); out.extend_from_slice(&start_height.to_be_bytes()); out.extend_from_slice(&end_height.to_be_bytes()); } Self::Peers => out.push(1), Self::Status => out.push(2) }
    Ok(())
} }
fn word(input: &mut &[u8]) -> Result<u64, DecodeError> { let (a, b) = input.split_first_chunk::<8>().ok_or(DecodeError::UnexpectedEnd { additional: 8 })?; *input = b; Ok(u64::from_be_bytes(*a)) }
impl Decode for GossipRpcResponse { fn decode(input: &mut &[u8], limit: u64) -> Result<Self, DecodeError> {
    if input.len() as u64 > limit { return Err(DecodeError::LimitExceeded); }
    match word(input)? {
        0 => { let n = word(input)?; if n > 9 { return Ok(Self::ClientBlocks(Err(ClientBlocksError::RoundTooLarge(n, word(input)?)))); } let mut v = Vec::new(); for _ in 0..n { v.push(Arc::from(*input)); } Ok(Self::ClientBlocks(Ok(v))) }
        1 => { let n = word(input)?; let mut v = Vec::new(); for _ in 0..n { v.push(word(input)?.to_be_bytes()[..4].try_into().unwrap()); } Ok(Self::Peers(v)) }
        2 => Ok(Self::Status(if word(input)? == 0 { None } else { Some(GossipStatus { heights: [word(input)?, word(input)?], hardfork: [word(input)?, word(input)?], round: Some(word(input)?) }) })),
        n => Err(DecodeError::OutsideUsizeRange(n)),
    }
} }
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TcpGreeting(pub bool, pub bool);
impl Encode for TcpGreeting { fn encode(&self, out: &mut Vec<u8>) -> Result<(), u8> { out.push(self.0 as u8); out.push(self.1 as u8); Ok(()) } }
impl Decode for TcpGreeting { fn decode(input: &mut &[u8], limit: u64) -> Result<Self, DecodeError> { let w = word(input)?; if w > limit { return Err(DecodeError::LimitExceeded); } Ok(Self(w & 1 != 0, w & 2 != 0)) } }
