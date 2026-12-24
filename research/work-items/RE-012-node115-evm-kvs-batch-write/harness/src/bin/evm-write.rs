//! Compile only. Model of the #115 evm kv batch writer 0x2ae3cc0 (node/src/evm_kvs.rs:101). No network operations.
use bincode_fork::{Encode, EncodeError, EncoderImpl, Writer};
use net_utils::tcp::asynchronous::Stream;
use std::{future::Future, hint::black_box, time::Instant};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Roots = (*const (), *const ());

fn roots<F: Future>(_: &F) -> Roots {
    (F::poll as *const (), std::ptr::drop_in_place::<F> as *const ())
}

/// The node's snapshot page: two boxed byte slices per row (32-byte stride at 0x2ae3f30).
pub enum EvmKvsMsg {
    Batch(Vec<(Box<[u8]>, Box<[u8]>)>),
    Done,
}

impl Encode for EvmKvsMsg {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        match self {
            Self::Batch(entries) => {
                encoder.write_u32(0)?;
                entries.encode(encoder)
            }
            Self::Done => encoder.write_u32(1),
        }
    }
}

#[allow(dead_code)]
pub enum E {
    A(u8, [u64; 8]), V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16, V17, V18, V19, V20,
    V21, V22, V23, V24, V25, V26, V27, V28, V29, V30, V31, V32, V33, V34, V35, V36, V37, V38, V39, V40,
    V41, V42, V43, V44, V45, V46, V47, V48, V49, V50, V51, V52, V53, V54, V55, V56, V57, V58, V59, V60,
    V61, V62, EvmKvsWrite(String), V64, V65, V66, V67,
}

fn elapsed(start: Instant) -> f64 {
    let seconds = Instant::now().checked_duration_since(start).map_or(0.0, |d| d.as_secs_f64());
    if seconds.is_finite() { seconds } else { 0.0 }
}

pub async fn write_batch(stream: &mut Stream, msg: EvmKvsMsg) -> Result<f64, E> {
    let start = Instant::now();
    stream.write_bincode(&msg, false, "write evm kv batch").await.map_err(|e| E::EvmKvsWrite(e.to_string()))?;
    Ok(elapsed(start))
}

/// Stand-in for the page loop of 0x2ae27c0: a batch per page, then Done, each awaited in place.
pub async fn send_pages(stream: &mut Stream, pages: Vec<Vec<(Box<[u8]>, Box<[u8]>)>>) -> Result<f64, E> {
    let mut total = 0.0;
    for page in pages {
        total += write_batch(stream, EvmKvsMsg::Batch(page)).await?;
    }
    Ok(total + write_batch(stream, EvmKvsMsg::Done).await?)
}

fn write(s: &'static mut Stream, p: Vec<Vec<(Box<[u8]>, Box<[u8]>)>>) -> Roots {
    roots(&send_pages(s, p))
}

fn greet(s: &'static mut Stream, g: &'static net_utils::gossip::TcpGreeting) -> Roots {
    roots(&s.write_bincode(g, false, "greeting"))
}

fn main() {
    black_box(write as *const ());
    black_box(greet as *const ());
}
