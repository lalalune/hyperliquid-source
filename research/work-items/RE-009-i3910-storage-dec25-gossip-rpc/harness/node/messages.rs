//! Layout stand-ins for the request, the reply, the shared state and the request log.
use chrono::{DateTime, Utc};
use codec::{Decode, DecodeError, Encode};
use parking_lot::{Mutex, RwLock};
use std::{collections::{BTreeMap, VecDeque}, fmt, hint::black_box, net::Ipv4Addr, sync::Arc};

pub struct A(Box<dyn Fn() + Send + Sync>);
pub struct B(Vec<u64>);
#[derive(Clone, Copy)]
pub enum Request { Blocks(u64, u64), Peers, Status }
#[derive(Clone, Copy)]
pub enum Phase { P0, P1(u64), P2(u64) }
#[derive(Clone, Copy)]
pub struct Status { phase: Phase, rest: [u64; 4] }
pub enum Peers { Flat(VecDeque<[u64; 3]>), Tree(BTreeMap<u64, u64>) }
pub enum BlocksError { E0(u64, u64), E1, E2, E3, E4, E5(u64), E6(u64, u64) }
pub enum Reply { Blocks(Result<Vec<(Arc<A>, Arc<B>)>, BlocksError>), Peers(Peers), Status(Status) }
impl fmt::Display for BlocksError {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(black_box((self, "blocks")).1) }
}
#[repr(C)]
pub struct Record { pub kind: &'static str, pub ip: Ipv4Addr, pub text: String }
#[repr(C)]
pub struct Served { pub request: Request, pub kind: &'static str, pub ip: Ipv4Addr, pub text: String }
pub struct Log(Vec<(DateTime<Utc>, String)>, [u64; 6]);
impl Log {
    /// Stand-in for the rolling record writer (0x4e3fb80, 0x4e3db10): only the arguments and the returned time are modelled.
    pub fn record<T>(&mut self, record: T) -> DateTime<Utc> {
        let time = Utc::now();
        for step in 0..black_box(3) {
            self.0.push((time, format!("{time:?} {step} {:?}", black_box(&record) as *const T)));
            self.0.push((time, format!("{step} {time:?} {:?}", black_box(&self.1))));
        }
        time
    }
}
pub struct Cache(Box<dyn Fn() + Send + Sync>);
pub struct Rate([u64; 60], Vec<u64>);
pub struct Context { pub cache: Arc<Mutex<Cache>>, pub peers: Arc<RwLock<Peers>>, pub log: Arc<Mutex<Log>>, pub rate: Arc<Mutex<Rate>> }
impl Context {
    #[inline(never)]
    pub fn reply(&self, ip: Ipv4Addr, request: Request) -> Reply {
        (self.cache.lock().0)();
        black_box(ip);
        match black_box(request) {
            Request::Blocks(a, b) if a < b => Reply::Blocks(Err(black_box(BlocksError::E0(a, b)))),
            Request::Blocks(..) => Reply::Blocks(Ok(black_box(Vec::new()))),
            Request::Peers => Reply::Peers(black_box(Peers::Tree(BTreeMap::new()))),
            Request::Status => Reply::Status(black_box(Status { phase: Phase::P0, rest: [0; 4] })),
        }
    }
}
impl Decode for Request {
    #[inline(never)]
    fn decode(bytes: &[u8], limit: u64) -> Result<Self, DecodeError> {
        match black_box((bytes, limit)).0 {
            [] => Err(DecodeError::V14(limit)),
            [0, ..] => Err(DecodeError::V17(String::from("x"))),
            [1, ..] => Ok(Self::Blocks(limit, 3)),
            [2, ..] => Ok(Self::Peers),
            _ => Ok(Self::Status),
        }
    }
}
impl Encode for Reply {
    #[inline(never)]
    fn encode(&self) -> Result<Vec<u8>, DecodeError> { black_box(self); Ok(black_box(Vec::new())) }
}
