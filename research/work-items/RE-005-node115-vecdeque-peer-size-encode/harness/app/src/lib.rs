//! Clean-room harness (MIT) for node #115 0x5826f50, <VecDeque<(NodeIp, PeerInfo)> as Encode>::encode with a
//! SizeWriter encoder (RE-005, issue 3929). Copied from RE-008-node115-vecdeque-entry-size-encode/harness
//! (wire and outer modules and the two extern fns unchanged; they are part of the crate whose CGU partitioning
//! the result depends on) with the module peers and outer3_size added.
//! Observed in #115 for 0x5826f50: 24-byte elements; per element an out-of-line u32 encode of the constant 0
//! (0x58220e0 with &0 at 0x459e6c), 4 raw bytes from +0, 1 byte from +16, a varint usize from +8.
//! NodeIp and PeerInfo follow the names in the registered node/src/gossip_rpc.rs windows (0x5aaa630);
//! Outer3 is a placeholder that gives the instance a caller.
use bincode::enc::{Encode, EncoderImpl, write::SizeWriter};

pub mod wire {
    use bincode::enc::{Encode, Encoder};
    use bincode::error::EncodeError;

    /// 12-byte date/time stand-in; its encode stays out of line, as 0x4eca960 does.
    pub struct Dt { pub d: i32, pub s: u32, pub f: u32 }
    impl Encode for Dt {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
            (self.d as i64 * 86400 + self.s as i64).encode(e)?;
            self.f.encode(e)?;
            Ok(())
        }
    }

    #[derive(bincode::Encode)]
    pub struct Entry { pub addr: [u8; 20], pub t: Dt }

    pub struct Item24 { pub a: u64, pub b: u64, pub c: u64 }
    impl Encode for Item24 {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
            self.a.encode(e)?;
            self.b.encode(e)?;
            self.c.encode(e)?;
            Ok(())
        }
    }
}

pub mod outer {
    use super::wire::{Entry, Item24};
    use std::collections::{BTreeMap, VecDeque};

    #[derive(bincode::Encode)]
    pub struct Outer {
        pub flag: bool,
        pub q: VecDeque<Entry>,
        pub r: VecDeque<(u64, [u8; 20])>,
        pub m: BTreeMap<u64, Vec<u32>>,
        pub s: Option<String>,
    }

    #[derive(bincode::Encode)]
    pub struct Outer2 {
        pub flag: bool,
        pub p: VecDeque<Item24>,
        pub m: BTreeMap<u64, Vec<u32>>,
        pub s: Option<String>,
    }
}

#[no_mangle]
pub extern "C" fn outer_size(o: &outer::Outer) -> usize {
    let mut enc = EncoderImpl::new(SizeWriter::default(), bincode::config::standard());
    match o.encode(&mut enc) {
        Ok(()) => enc.into_writer().bytes_written,
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "C" fn outer2_vec(o: &outer::Outer2) -> usize {
    bincode::encode_to_vec(o, bincode::config::standard()).map(|v| v.len()).unwrap_or(0)
}

pub mod peers {
    use std::collections::{BTreeMap, VecDeque};

    pub enum NodeIp { Ip(std::net::Ipv4Addr) }
    impl bincode::Encode for NodeIp {
        fn encode<E: bincode::enc::Encoder>(&self, e: &mut E) -> Result<(), bincode::error::EncodeError> {
            match self {
                NodeIp::Ip(a) => { <u32 as bincode::Encode>::encode(&0u32, e)?; bincode::Encode::encode(a, e)?; Ok(()) }
            }
        }
    }

    #[derive(bincode::Encode)]
    pub struct PeerInfo { pub verified: bool, pub connection_count: usize }

    #[derive(bincode::Encode)]
    pub struct Outer3 {
        pub flag: bool,
        pub p: VecDeque<(NodeIp, PeerInfo)>,
        pub m: BTreeMap<u64, Vec<u32>>,
        pub s: Option<String>,
    }
}

#[no_mangle]
pub extern "C" fn outer3_size(o: &peers::Outer3) -> usize {
    let mut enc = EncoderImpl::new(SizeWriter::default(), bincode::config::standard());
    match o.encode(&mut enc) {
        Ok(()) => enc.into_writer().bytes_written,
        Err(_) => 0,
    }
}
