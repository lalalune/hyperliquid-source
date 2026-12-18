use serde::{Serialize, Serialize as Ser, Serializer};
use std::hint::black_box;
mod l1_map;
use l1_map::L1Map;
#[derive(PartialEq, Eq)]
pub struct User([u8; 20]);
#[derive(Ser, PartialEq)]
pub struct VoteWeight(u64);
#[derive(PartialEq)]
pub struct Time(chrono::NaiveDateTime);
#[derive(Ser, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum VoteChoice {
    Yes,
    No,
    Abstain,
}
#[derive(Ser, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ProposalCategory {
    Accelerated,
    Constitutional,
    Ecosystem,
    Electoral,
}
#[derive(Ser, PartialEq)]
pub struct Vote {
    pub choice: VoteChoice,
    pub weight: VoteWeight,
}
#[derive(Ser, PartialEq)]
pub struct Proposal {
    pub title: String,
    pub description: String,
    pub end: Time,
    pub votes: L1Map<User, Vote>,
    pub proposer: User,
    pub quorum: VoteWeight,
    pub category: ProposalCategory,
}
#[inline(never)]
fn send_time<S: serde::Serializer>(
    s: S,
    name: &'static str,
    t: &chrono::NaiveDateTime,
) -> Result<S::Ok, S::Error> {
    s.serialize_newtype_struct(name, t)
}
impl Serialize for Time {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        send_time(s, "Time", &self.0)
    }
}
#[derive(Serialize)]
struct Date(#[serde(serialize_with = "other")] chrono::NaiveDateTime);
fn other<S: serde::Serializer>(t: &chrono::NaiveDateTime, s: S) -> Result<S::Ok, S::Error> {
    send_time(s, "DateTime", t)
}
struct Dynamic(&'static str, chrono::NaiveDateTime);
impl Serialize for Dynamic {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        send_time(s, self.0, &self.1)
    }
}
fn main() {
    black_box(rmp_serde::to_vec::<Dynamic> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<Date> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<Proposal> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<Vec<Proposal>> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<Vote> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<User> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<VoteWeight> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<ProposalCategory> as fn(_) -> _);
}
impl Serialize for User {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut buf = [0; 42];
        s.serialize_str(hex_text::to_hex_raw(&mut buf, &self.0, false))
    }
}
