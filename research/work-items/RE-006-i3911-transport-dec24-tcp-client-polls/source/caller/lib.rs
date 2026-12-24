//! Callers that make the client polls and the functions around them live, as in the node.
use std::{future::Future, hint::black_box, net::SocketAddr};
use wire::{ChunkTimeout, Client, Stream};

type Roots = (*const (), *const ());
fn roots<F: Future>(_: &F) -> Roots { (F::poll as *const (), std::ptr::drop_in_place::<F> as *const ()) }

fn write(client: &mut Client, bytes: &[u8]) -> Roots { roots(&client.write(bytes, 5.0)) }
fn connect(client: &mut Client, seconds: f64) -> Roots { roots(&client.connect(seconds)) }

// Other users of the stream functions: with them those stay calls, as in #115.
async fn peer(address: SocketAddr) -> Option<Stream> { Stream::connect(address).await.ok() }
async fn send(stream: &mut Stream, bytes: &[u8]) -> bool { stream.write_timed(bytes, ChunkTimeout::of(3.0)).await.is_ok() }
fn dial(address: SocketAddr) -> Roots { roots(&peer(address)) }
fn chunk(stream: &mut Stream, bytes: &[u8]) -> Roots { roots(&send(stream, bytes)) }

// A second user of the deadline around Stream::connect. It is dropped at link time, but until
// then it keeps the helper a separate function, so the helper is inlined only after linking.
async fn timed(address: SocketAddr) -> Option<Stream> { lu::measure_bound(Stream::connect(address), 5.0, "peer", true).await.ok()?.ok() }
#[inline(never)]
pub fn unlinked(address: SocketAddr) -> Roots { roots(&timed(address)) }

mod messages {
    use anyhow::{Error, anyhow};
    #[inline(never)] pub fn one(a: &str) -> Error { anyhow!("first {a}") }
    #[inline(never)] pub fn two(a: &str, b: u32) -> Error { anyhow!("second {a} {b}") }
}

#[inline(never)]
pub fn keep() {
    black_box([messages::one as *const (), messages::two as *const ()]);
    black_box([write as *const (), connect as *const (), dial as *const (), chunk as *const ()]);
    black_box([Client::new as *const (), Client::retarget as *const (), Client::disconnect as *const (), Client::close as *const (), Stream::new as *const ()]);
}
