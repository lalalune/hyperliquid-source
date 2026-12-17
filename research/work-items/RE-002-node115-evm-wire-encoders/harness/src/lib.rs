#![forbid(unsafe_code)]
//! `Serialize` side of the #115 EVM block and transaction wire records.
pub mod wire;
pub mod queue;
use serde::Serialize;
use std::{fs::File, hint::black_box, io::BufWriter};
use rmp_serde::{encode::Error, Serializer};
pub fn all<T: Serialize>() {
    black_box((|x: &T| rmp_serde::to_vec_named(x)) as fn(&T) -> Result<Vec<u8>, Error>);
    black_box((|x: &T| { let mut s = Serializer::new(Vec::new()).with_struct_map(); x.serialize(&mut s)?; Ok(s.into_inner()) }) as fn(&T) -> Result<Vec<u8>, Error>);
    black_box((|x: &T, f: File| { let mut w = BufWriter::new(f); rmp_serde::encode::write_named(&mut w, x) }) as fn(&T, File) -> Result<(), Error>);
    black_box((|x: &T| serde_json::to_vec(x)) as fn(&T) -> serde_json::Result<Vec<u8>>);
    black_box((|x: &T| serde_json::to_vec_pretty(x)) as fn(&T) -> serde_json::Result<Vec<u8>>);
    black_box((|x: &T, f: File| serde_json::to_writer(BufWriter::new(f), x)) as fn(&T, File) -> serde_json::Result<()>);
    black_box((|x: &T, f: File| serde_json::to_writer_pretty(BufWriter::new(f), x)) as fn(&T, File) -> serde_json::Result<()>);
}
pub fn run_all() { all::<wire::SealedBlockWire>(); all::<wire::EvmBlockWire>(); all::<wire::TransactionSignedWire>(); all::<queue::L1ToEvmErc20Transfer>(); all::<queue::L1ToEvmNativeTokenTransfer>(); }
