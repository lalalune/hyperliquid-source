#![forbid(unsafe_code)]
use serde::Serialize;
use std::hint::black_box as keep;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "map.rs"]
mod l1;
use l1::L1Map as Map;
#[derive(Serialize)]
struct HardQuorum {
    q: f64,
    i: f64,
}
#[derive(Serialize)]
struct ValueState {
    vks: Map<[u8; 20], ()>,
    hvs: Map<[u8; 20], ()>,
}
#[derive(Serialize)]
enum QuorumStatus {
    Q(()),
    N,
}
#[derive(Serialize)]
struct UniqueKeyState {
    qst: QuorumStatus,
    vts: Map<(), ValueState>,
}
#[derive(Serialize)]
struct VoteTracker {
    name: String,
    hsc: HardQuorum,
    i: Map<(), UniqueKeyState>,
}
#[derive(Serialize)]
struct Wei(u64);
#[derive(Serialize)]
struct Standing {
    vas: Map<[u8; 20], Wei>,
    qsf: f64,
}
#[derive(Serialize)]
pub struct EpochVote<T> {
    eti: T,
    vtr: Nested<VoteTracker>,
    qre: bool,
    sta: Nested<Standing>,
}
fn main() {
    keep(dynamic as fn(_, _, _) -> _);
    type Json<'a> =
        &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
    keep(EpochVote::<chrono::NaiveDateTime>::serialize::<Json> as *const ());
    keep(rmp_serde::to_vec_named::<EpochVote<chrono::NaiveDateTime>> as *const ());
    keep(EpochVote::<Time>::serialize::<&mut rmp_serde::Serializer<Vec<u8>>> as *const ());
    keep(rmp_serde::to_vec_named::<Stamp> as *const ());
    keep(rmp_serde::to_vec_named::<EpochVote<Time>> as *const ());
}
struct Stamp(chrono::NaiveDateTime, &'static str);
impl Serialize for Stamp {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        timed(s, self.1, &self.0)
    }
}
struct Nested<T>(T);
impl<T: Serialize> Serialize for Nested<T> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}
struct Time(chrono::NaiveDateTime);
type Buffer = rmp_serde::Serializer<Vec<u8>>;
fn dynamic(k: &'static str, t: &Time, s: &mut Buffer) -> Result<(), rmp_serde::encode::Error> {
    timed(s, k, &t.0)
}

#[inline(never)]
fn timed<S: serde::Serializer>(
    s: S,
    k: &'static str,
    t: &chrono::NaiveDateTime,
) -> Result<S::Ok, S::Error> {
    s.serialize_newtype_struct(k, t)
}
impl Serialize for Time {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        timed(s, "Time", &self.0)
    }
}
