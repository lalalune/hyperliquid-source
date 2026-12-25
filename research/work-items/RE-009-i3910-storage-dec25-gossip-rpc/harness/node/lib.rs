//! Node #115 task that answers one gossip RPC request (node/src/gossip_rpc.rs:107, 0x5a60a50).
use messages::{Context, Record, Reply, Request, Served};
use std::{future::Future, hint::black_box, net::Ipv4Addr};
use tokio::sync::{OwnedSemaphorePermit};
use wire::{Stream, TcpRead, TcpWrite};

mod messages;
mod table;

async fn handle_rpc(context: Context, ip: Ipv4Addr, mut stream: Stream) {
    match TcpRead(&mut stream, true).read_bincode::<Request>(1000, false, &format!("gossip rpc request {ip}")).await {
        Ok(request) => {
            let reply = context.reply(ip, request);
            let (text, blocking) = match &reply {
                Reply::Blocks(Ok(blocks)) => (format!("sent {} client blocks", blocks.len()), true),
                Reply::Blocks(Err(err)) => (err.to_string(), false),
                _ => ("ok".to_string(), false),
            };
            let text = match TcpWrite(&mut stream).write_bincode(&reply, blocking, "send gossip rpc resp").await {
                Ok(()) => text,
                Err(err) => format!("could not send response: {err}"),
            };
            context.log.lock().record(Served { kind: "request", ip, request, text });
        }
        Err(err) => {
            context.log.lock().record(Record { kind: "request", ip, text: format!("could not read request: {err}") });
        }
    }
}

fn rpc_task(stream: Stream, context: Context, permits: (OwnedSemaphorePermit, OwnedSemaphorePermit), ip: Ipv4Addr) -> impl Future<Output = ()> {
    async move {
        let _ = lu::transfer(handle_rpc(context, ip, stream), 20.0, "gossip_handle_rpc").await;
        drop(permits);
    }
}

fn roots<F: Future>(_: &F) -> [*const (); 2] { [F::poll as *const (), std::ptr::drop_in_place::<F> as *const ()] }
fn task(stream: Stream, context: Context, permits: (OwnedSemaphorePermit, OwnedSemaphorePermit), ip: Ipv4Addr) -> [*const (); 2] { roots(&rpc_task(stream, context, permits, ip)) }
// From here on: users that keep shared functions out of line, as in #115. They are build devices, not evidence.
async fn frame(stream: &mut Stream, desc: &str) -> bool { TcpRead(stream, false).read_bytes(100, desc).await.is_ok() }
fn frame_user(stream: &mut Stream, desc: &str) -> [*const (); 2] { roots(&frame(stream, desc)) }
async fn raw(stream: &mut Stream, desc: &[u8]) -> bool { stream.write_timed(desc, wire::ChunkTimeout::DEFAULT).await.is_ok() }
fn raw_user(stream: &mut Stream, desc: &[u8]) -> [*const (); 2] { roots(&raw(stream, desc)) }
fn decode_user(bytes: &[u8]) -> bool { wire::decode::<Request>(bytes, 7, true, "x").is_ok() }
fn encode_user(reply: &Reply) -> Vec<u8> { wire::encode(reply, true, "x") }
fn permit_user(permits: (OwnedSemaphorePermit, OwnedSemaphorePermit), context: Context, reply: Reply) { drop(permits); drop(context); drop(reply); }
fn log_user(log: &mut messages::Log, a: Record, b: Served) { log.record(a); log.record(b); }
#[inline(never)]
fn other_error(n: u64, m: u64) -> anyhow::Error { anyhow::anyhow!("other {n}: {m}") }
#[inline(never)]
pub fn keep() {
    table::keep();
    black_box([task as *const (), frame_user as *const (), raw_user as *const (), encode_user as *const ()]);
    black_box([permit_user as *const (), other_error as *const (), decode_user as *const (), log_user as *const ()]);
}
