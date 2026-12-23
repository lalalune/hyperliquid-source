use base::records::Writer;
use bincode_fork::{enc::{EncoderImpl, Writer as Writer_}, Encode, EncodeError};
use net_utils::tcp::asynchronous::Stream;
use parking_lot::Mutex;
use serde::Serialize;
use std::{collections::{BTreeMap, VecDeque}, sync::Arc};

#[derive(Clone, Copy)]
pub struct Ip(pub u32);

impl Serialize for Ip {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        to.collect_str(&std::net::Ipv4Addr::from(self.0))
    }
}

/// The two owned forms of the target's `L1Map`: 0x20 bytes, 96 bytes per entry.
pub enum L1Map {
    List(VecDeque<[u64; 12]>),
    Map(BTreeMap<u64, [u64; 11]>),
}

pub struct SignatureMaps {
    pub left: L1Map,
    pub right: L1Map,
}

/// The hash a state greeting carries. Only the storage each form owns is established here.
pub enum GreetingHash {
    Signatures(Vec<[u64; 9]>, Vec<[u64; 9]>),
    Maps(SignatureMaps),
    Fixed(Box<[u64; 0x1830 / 8]>),
}

/// 0xa0 bytes. Only the first form owns storage. The wire enum has six forms.
pub enum Greeting {
    State { blob: Vec<u8>, hash: GreetingHash, rest: [u64; 9] },
    Heights([u64; 3]),
    Kind2,
    Kind3,
    Kind4,
    Kind5,
}

impl Encode for Greeting {
    #[inline(never)]
    fn encode<W: Writer_>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        match self {
            Self::State { rest, .. } => rest[0].encode(encoder),
            Self::Heights(heights) => heights[0].encode(encoder),
            _ => 0u64.encode(encoder),
        }
    }
}

pub type Log = Arc<Mutex<Writer>>;

#[inline(never)]
pub fn reject(mut stream: Stream, greeting: Greeting, ip: Ip, log: Log) {
    tokio::spawn(async move {
        if let Err(err) = stream.write_bincode(&greeting, false, "connection_limit_checks error").await {
            log.lock().append(("could not send rejection greeting", ip, err.to_string()));
        }
    });
}

