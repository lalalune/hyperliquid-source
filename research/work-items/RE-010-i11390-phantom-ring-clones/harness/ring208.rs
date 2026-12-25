//! Clone of a ring with rows of 0xd0 bytes. The row is a stand-in: only its size and the fact that its clone stays out of
//! line reach the body of `VecDeque::clone`. Compiled, never run.
#![allow(dead_code)]
#[path = "../../RE-001-node115-l1map-sampler/jem.rs"] mod jem;
use std::{collections::{BTreeMap, VecDeque}, hint::black_box};
#[derive(Clone, Copy)] pub struct User([u8; 20]);
#[derive(Clone)] pub enum Store<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
#[derive(Clone)] pub struct Map<K, V> { store: Store<K, V> }
#[derive(Clone)] pub struct Record { a: [u64; 6], m: Map<User, u64>, n: Map<u64, u64>, o: Option<String>, s: String, q: Vec<u64> }
type Row = (User, Record);
const _: () = assert!(size_of::<Row>() == 0xd0);
fn main() { black_box(<VecDeque<Row> as Clone>::clone as fn(&VecDeque<Row>) -> VecDeque<Row>); }
