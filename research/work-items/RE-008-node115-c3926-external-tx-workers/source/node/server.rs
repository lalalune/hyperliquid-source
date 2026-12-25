//! Model of the start of the external-transaction workers in node/src/consensus/server.rs. MIT.
//! Names are inferred. The loop bodies are stand-ins: they only use the captured values.
use crate::{channel::{scheduled, Scheduled}, check};
use net::{Receiver, Sender};
use std::{hint::black_box, sync::Arc};
pub type Bytes = Arc<Vec<u8>>;
pub type Address = [u8; 20];
pub enum Frame { Plain(Bytes), Split(Arc<[u64; 60]>, Arc<Vec<Bytes>>) }
pub enum Task { Send(Box<[u64; 50]>), Bytes(Bytes), Commit(Vec<[u64; 30]>, [u64; 5]), Tick([u64; 6]) }
pub struct Network { head: [u64; 38], lock: [u64; 8], owned: Vec<Box<dyn Send + Sync>> }
pub struct Numbers { words: [u64; 12], map: std::sync::Mutex<std::collections::BTreeMap<[u8; 32], u64>> }
#[repr(C)]
pub struct Server { head: [u64; 12], tasks: Sender<Task>, mid: [u64; 5], network: Arc<Network>, numbers: Arc<Numbers>, tail: [u64; 20], address: Address }
impl Server {
    /// Starts the worker that numbers received transactions and the one that forwards them to the
    /// other validators and to this server's own queue.
    #[inline(never)]
    pub fn start_external_txs(&self, mut input: Receiver<Vec<u8>>, links: Scheduled<Frame>) {
        let (relay, mut output) = scheduled::<Bytes>("external_tx_forwarder", true);
        let network = self.network.clone();
        let tasks = self.tasks.clone();
        let from = self.address;
        let numbers = self.numbers.clone();
        let mut next = 0u64;
        base::spawn("external_tx_recver", async move {
            while let Some(bytes) = input.recv().await {
                check(&(&numbers, &next));
                next = next.saturating_add(1);
                let bytes = Arc::new(bytes);
                links.send(Frame::Plain(bytes.clone()));
                relay.send_at(net::now(), bytes);
            }
        });
        base::spawn("external_tx_forwarder", async move {
            while let Some(bytes) = output.recv().await {
                check(&(&bytes, &from));
                check(&&network);
                let _ = tasks.send(Task::Bytes(bytes));
            }
        });
    }
}
/// Other owners of the same values, which keep the destructors out of line.
#[inline(never)]
fn retain<T>(a: T, b: &mut Vec<T>) { b.clear(); drop(a) }
#[inline(never)]
pub fn keep() {
    black_box(Server::start_external_txs as fn(_, _, _));
    black_box(retain::<Receiver<Vec<u8>>> as fn(_, _));
    black_box(retain::<Scheduled<Frame>> as fn(_, _));
    black_box(retain::<Scheduled<Bytes>> as fn(_, _));
    black_box(retain::<Sender<Bytes>> as fn(_, _));
    black_box(retain::<Sender<(chrono::NaiveDateTime, Bytes)>> as fn(_, _));
    black_box(retain::<Receiver<(chrono::NaiveDateTime, Bytes)>> as fn(_, _));
    black_box(retain::<Receiver<Bytes>> as fn(_, _));
    black_box(retain::<Sender<Task>> as fn(_, _));
    black_box(base::other as fn(_, _, _));
}
