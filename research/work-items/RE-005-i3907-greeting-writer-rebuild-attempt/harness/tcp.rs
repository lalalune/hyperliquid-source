//! TcpGreeting into a Vec<u8>: node 115 0x2cd8270 experiment.
use size_model::*;
use std::hint::black_box;

pub mod m_greet {
    use super::*;
    #[derive(Clone, Copy)]
    pub enum BroadcastGroup { Default, SplitClientBlocks }
    #[derive(Clone, Copy)]
    pub enum TcpId { Live }
    #[derive(Clone, Copy)]
    pub struct Greeting { pub send_abci: bool, pub broadcast_group: BroadcastGroup, pub id: TcpId }
    impl Encode for BroadcastGroup {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            #[cfg(cast)]
            { (*self as u32).encode(e) }
            #[cfg(not(any(arm_merge, cast)))]
            { match self { Self::Default => { 0u32.encode(e)?; Ok(()) } Self::SplitClientBlocks => { 1u32.encode(e)?; Ok(()) } } }
            #[cfg(all(arm_merge, not(cast)))]
            { (match self { Self::Default => 0u32, Self::SplitClientBlocks => 1u32 }).encode(e) }
        }
    }
    impl Encode for TcpId {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            #[cfg(id_plain)]
            { 0u32.encode(e) }
            #[cfg(not(id_plain))]
            { match self { Self::Live => { 0u32.encode(e)?; Ok(()) } } }
        }
    }
    impl Encode for Greeting {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.send_abci.encode(e)?;
            self.broadcast_group.encode(e)?;
            self.id.encode(e)?;
            Ok(())
        }
    }
    #[inline(never)]
    pub fn encode_to_vec<T: Encode>(v: T, config: [u64; 2]) -> Result<Vec<u8>, EncodeError> {
        let mut enc = Vecer { config, writer: VecWriter { inner: Vec::with_capacity(3) } };
        v.encode(&mut enc)?;
        Ok(enc.writer.inner)
    }
}
use m_greet::*;

fn main() {
    #[cfg(take_ref)]
    black_box(<&'static Greeting as Encode>::encode::<Vecer> as fn(&&'static Greeting, &mut Vecer) -> Res);
    let g = Greeting { send_abci: black_box(true), broadcast_group: black_box(BroadcastGroup::Default), id: TcpId::Live };
    let r = encode_to_vec(black_box(&g), black_box([0, 0]));
    black_box(r.is_ok());
    let mut a = vec![1u64]; let mut b = vec![1u32];
    reserve_users(black_box(&mut a), black_box(&mut b), black_box(3));
}
