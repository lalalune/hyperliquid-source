//! Node #115 reader task of the non-validator stream (node/src/nv_stream.rs:487, 0x5a806f0).
use anyhow::{Result, anyhow};
use messages::Event;
use node115_base::limited_display::LimitedDisplay;
use std::{future::Future, hint::black_box, sync::LazyLock};
use tokio::sync::broadcast::{self, Sender};
use wire::{Stream, TcpRead};

mod messages;
mod table;
static PROGRAM: LazyLock<String> = LazyLock::new(|| {
    let Ok(path) = std::env::current_exe() else { return String::new(); };
    path.file_name().and_then(|name| name.to_str()).unwrap_or_default().to_owned()
});
fn program() -> &'static str { PROGRAM.as_str() }
fn now() -> chrono::format::DelayedFormat<chrono::format::StrftimeItems<'static>> { chrono::Utc::now().naive_utc().format("%Y-%m-%dT%H:%M:%S%.3fZ") }

async fn forward_one(tcp_stream: &mut Stream, blocks: &Sender<Event>) -> Result<()> {
    let message =
        lu::transfer(TcpRead(tcp_stream, false).read_bincode(10_000_000, false, "gossip stream msg"), 20.0, "nv_stream_msg").await??;
    blocks.send(message).map_err(|_| anyhow!("client block receiver closed"))?;
    Ok(())
}

fn client_block_reader(mut tcp_stream: Stream, blocks: Sender<Event>) -> impl Future<Output = ()> {
    async move { loop {
        if let Err(err) = forward_one(&mut tcp_stream, &blocks).await {
            println!(
                "{} WARN >>> {} @@ {} @@ [tcp_stream.peer_addr(): {:?}]\n",
                now(), program(), LimitedDisplay(format_args!("client_block_reader error, ending task: {err}")), LimitedDisplay(&tcp_stream.peer_addr())
            );
            break;
        }
    } }
}

fn roots<F: Future>(_: &F) -> [*const (); 2] { [F::poll as *const (), std::ptr::drop_in_place::<F> as *const ()] }
fn reader(stream: Stream, blocks: Sender<Event>) -> [*const (); 2] { roots(&client_block_reader(stream, blocks)) }
// From here on: users that keep shared functions out of line, as in #115. They are build devices, not evidence.
async fn frame(stream: &mut Stream, desc: &str) -> bool { TcpRead(stream, false).read_bytes(100, desc).await.is_ok() }
fn frame_user(stream: &mut Stream, desc: &str) -> [*const (); 2] { roots(&frame(stream, desc)) }
fn receive(rx: &mut broadcast::Receiver<Event>) -> [*const (); 2] { roots(&rx.recv()) }
fn channel() -> (Sender<Event>, broadcast::Receiver<Event>) { broadcast::channel(1000) }
fn decode_user(bytes: &[u8]) -> bool { wire::decode::<Event>(bytes, 7, true, "x").is_ok() }
#[inline(never)]
fn other_error(n: u64, m: u64) -> anyhow::Error { anyhow!("other {n}: {m}") }
fn finish(tx: Sender<Event>) { drop(tx) }
#[inline(never)]
pub fn keep() {
    table::keep();
    black_box([reader as *const (), frame_user as *const (), receive as *const (), channel as *const ()]);
    black_box([finish as *const (), other_error as *const (), decode_user as *const ()]);
}
