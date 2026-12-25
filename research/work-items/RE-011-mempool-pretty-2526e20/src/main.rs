//! Pretty JSON writer of the HyperEVM mempool: a map from address to timed signed transactions.
use alloy_consensus::{EthereumTxEnvelope, TxEip4844, TxEnvelope};
use alloy_eip2930::AccessListItem;
use chrono::NaiveDateTime;
use serde::{Serialize, Serializer};
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Address(pub [u8; 20]);
impl Serialize for Address {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut buf = const_hex::Buffer::<20, true>::new();
        s.serialize_str(buf.format(&self.0))
    }
}

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub struct Iter<'a, K, V> { entries: Entries<'a, K, V> }
enum Entries<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<'a, K, V> Iterator for Entries<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self { Self::Small(d) => d.next().map(|(k, v)| (k, v)), Self::Large(t) => t.next() }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { Self::Small(d) => d.size_hint(), Self::Large(t) => t.size_hint() }
    }
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> { self.entries.next() }
    fn size_hint(&self) -> (usize, Option<usize>) { self.entries.size_hint() }
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter { entries: match self { Self::Small(d) => Entries::Small(d.iter()), Self::Large(t) => Entries::Large(t.iter()) } }
    }
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self.iter()) }
}

type Pretty<'a, 'b> = &'a mut serde_json::Serializer<&'b mut Vec<u8>, serde_json::ser::PrettyFormatter<'b>>;
type Row = (NaiveDateTime, wire::Signed);

/// The record that holds the map; its field entry calls the writer under study.
#[derive(Serialize)]
pub struct Mempool { address_to_txs: L1Map<Address, Vec<Row>>, len: u64 }
fn mempool(m: &Mempool) -> serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(m) }
#[cfg(not(feature = "control"))]
fn mempool_rmp(m: &Mempool) -> Result<Vec<u8>, rmp_serde::encode::Error> { rmp_serde::to_vec_named(m) }
/// Further users of the shared parts; they stand for the node's other writers and are not compared.
fn times(s: Pretty<'_, '_>, v: &Vec<NaiveDateTime>) -> serde_json::Result<()> { s.collect_seq(v) }
fn tree(it: &mut btree_map::Iter<'_, Address, Vec<Row>>) -> usize { let mut n = 0; while let Some((_, v)) = it.next() { n += v.len() } n }
fn addresses(s: Pretty<'_, '_>, v: &Vec<Address>) -> serde_json::Result<()> { s.collect_seq(v) }
fn signed(s: Pretty<'_, '_>, v: &Vec<wire::TransactionSigned>) -> serde_json::Result<()> { s.collect_seq(v) }
fn drops(v: &mut Vec<wire::TransactionSigned>) { v.clear() }
fn wires(v: &[wire::Signed]) -> Vec<wire::TransactionSigned> { v.iter().map(|x| x.clone().into()).collect() }
fn rows(v: &Vec<wire::Signed>) -> Vec<wire::Signed> { v.clone() }

fn main() {
    black_box(mempool as *const ());
    #[cfg(not(feature = "control"))]
    black_box(mempool_rmp as *const ());
    black_box(times as *const ());
    black_box(tree as *const ());
    black_box(addresses as *const ());
    black_box(signed as *const ());
    black_box(drops as *const ());
    black_box(wires as *const ());
    black_box(rows as *const ());
    black_box(<wire::Signed as Clone>::clone as fn(&_) -> _);
    black_box(<btree_map::Iter<'static, Address, Vec<Row>> as Iterator>::next as *const ());
    black_box(std::ptr::drop_in_place::<wire::TransactionSigned> as *const ());
    black_box(<TxEnvelope as Clone>::clone as fn(&_) -> _);
    black_box(<EthereumTxEnvelope<TxEip4844> as Clone>::clone as fn(&_) -> _);
    black_box(<Vec<AccessListItem> as Clone>::clone as fn(&_) -> _);
}
