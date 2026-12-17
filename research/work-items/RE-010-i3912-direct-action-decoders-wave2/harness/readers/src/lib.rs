use node115_alt_trading_action_deserialize::vote_global::VoteGlobalAction;
use serde::Deserialize;
use std::{collections::BTreeMap, fs::File, hint::black_box, io::BufReader};

pub type MpRef = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'static, [u8]>>;
pub type MpFile = rmp_serde::Deserializer<rmp_serde::decode::ReadReader<BufReader<File>>>;
pub type JsonStr = serde_json::Deserializer<serde_json::de::StrRead<'static>>;
pub type JsonFile = serde_json::Deserializer<serde_json::de::IoRead<BufReader<File>>>;

pub fn keep_io<T: Deserialize<'static>>() {
    black_box(T::deserialize::<&'static mut MpFile> as fn(_) -> _);
    black_box(T::deserialize::<&'static mut JsonFile> as fn(_) -> _);
    black_box(T::deserialize::<serde_json::Value> as fn(_) -> _);
}

pub fn keep_containers<T: Deserialize<'static>>() {
    black_box(<Option<T>>::deserialize::<&'static mut MpRef> as fn(_) -> _);
    black_box(<Vec<T>>::deserialize::<&'static mut MpRef> as fn(_) -> _);
    black_box(<BTreeMap<String, T>>::deserialize::<&'static mut MpRef> as fn(_) -> _);
    black_box(<Option<T>>::deserialize::<&'static mut JsonStr> as fn(_) -> _);
    black_box(<Vec<T>>::deserialize::<&'static mut JsonStr> as fn(_) -> _);
    black_box(<BTreeMap<String, T>>::deserialize::<&'static mut JsonStr> as fn(_) -> _);
}

#[inline(never)]
pub fn votes() {
    keep_io::<VoteGlobalAction>();
    keep_containers::<VoteGlobalAction>();
}
