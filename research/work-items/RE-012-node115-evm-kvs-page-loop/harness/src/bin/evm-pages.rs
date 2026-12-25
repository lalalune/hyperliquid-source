//! Compile only. Model of the #115 evm kv page loop 0x2ae27c0 (node/src/evm_kvs.rs:17) and its batch writer 0x2ae3cc0
//! (node/src/evm_kvs.rs:101). No network operations.
use bincode_fork::{Encode, EncodeError, EncoderImpl, Writer};
use net_utils::tcp::asynchronous::Stream;
use base::{lu, shard::{db_path, RocksDbShard}};
use rocksdb::{Direction, IteratorMode, Options, DB};
use std::{future::Future, hint::black_box, sync::Arc, time::Instant};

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

type Row = (Box<[u8]>, Box<[u8]>);

/// The snapshot source handed over by the listener: the data directory and one more word.
pub struct EvmSource {
    pub dir: String,
    pub id: u64,
}

/// Stand-in for the blocking page reader run in the task (not part of the compared window).
fn read_page(cursor: Option<Box<[u8]>>, db: &DB) -> Result<(Vec<Row>, u64), E> {
    let mode = match &cursor {
        None => IteratorMode::Start,
        Some(k) => IteratorMode::From(k, Direction::Forward),
    };
    let mut rows = Vec::new();
    let mut charge = 0u64;
    for item in db.iterator(mode) {
        let (k, v) = item.map_err(|e| E::EvmKvsWrite(e.into_string()))?;
        charge = charge.saturating_add(k.len() as u64 + 32 + v.len() as u64);
        rows.push((k, v));
        if charge > 1_000_000 {
            break;
        }
    }
    Ok((rows, charge))
}

/// Accumulate seconds: +inf saturates to 2^64, NaN and negative sums become 0.
fn add(total: &mut f64, x: f64) {
    let sum = *total + x;
    *total = if sum.is_infinite() && sum.is_sign_positive() { u64::MAX as f64 } else if sum.is_finite() && sum >= 0.0 { sum } else { 0.0 };
}

pub async fn send_evm_kvs(tcp_stream: &mut Stream, source: EvmSource) -> Result<(), E> {
    let start = Instant::now();
    let path = db_path(RocksDbShard::EvmState, &source.dir);
    let db = Arc::new(DB::open_for_read_only(&Options::default(), path, true).map_err(|e| E::EvmKvsWrite(e.into_string()))?);
    let mut n_total_bytes = 0u64;
    let mut total_batch_duration = 0.0;
    let mut total_write_duration = 0.0;
    let mut n_batches = 0u64;
    let mut cursor: Option<Box<[u8]>> = None;
    loop {
        let batch_start = Instant::now();
        let db = db.clone();
        let (rows, n_bytes) = lu::spawn_blocking(move || read_page(cursor, &db), "write_evm_kvs_batch")
            .await
            .map_err(|e| E::EvmKvsWrite(e.to_string()))??;
        let Some((key, _)) = rows.last() else { break };
        cursor = Some(key.clone());
        let batch_duration = elapsed(batch_start);
        let write_duration = write_batch(tcp_stream, EvmKvsMsg::Batch(rows)).await?;
        let _ = base::build_mode::cached_arguments();
        // Saturating byte count. This spelling (overflow test on one operand order, saturating add on the
        // other) reproduces the two conditional moves at 0x2ae3058..0x2ae3062; saturating_add, checked_add
        // and the same body in a helper do not (offline.log). A build form, not a claim about the original text.
        n_total_bytes = {
            let (sum, overflow) = n_bytes.overflowing_add(n_total_bytes);
            if overflow { n_total_bytes.saturating_add(n_bytes) } else { sum }
        };
        add(&mut total_batch_duration, batch_duration);
        add(&mut total_write_duration, write_duration);
        n_batches = n_batches.saturating_add(1);
    }
    add(&mut total_write_duration, write_batch(tcp_stream, EvmKvsMsg::Done).await?);
    let elapsed = elapsed(start);
    if n_total_bytes >= 50_000_000_000 {
        base::crit!("rocksdb from tcp stream large"; n_total_bytes);
    }
    base::warn_fields!("wrote evm kvs to stream"; tcp_stream.peer_addr(), n_total_bytes, total_batch_duration,
        total_write_duration, elapsed);
    Ok(())
}

/// Stand-ins for the two listeners (0x2accee0 and 0x2ad0db0): each awaits the page loop once.
pub async fn registered(s: &mut Stream, a: EvmSource, close: bool) -> Result<bool, E> {
    send_evm_kvs(s, a).await?;
    Ok(close)
}

pub async fn replica(s: &mut Stream, a: EvmSource) -> Result<(), E> {
    send_evm_kvs(s, a).await?;
    black_box(());
    Ok(())
}

fn pages(s: &'static mut Stream, a: EvmSource) -> Roots {
    roots(&registered(s, a, true))
}

fn pages2(s: &'static mut Stream, a: EvmSource) -> Roots {
    roots(&replica(s, a))
}

/// Other owners of a database in the node crate: keep its drop glue a shared function.
fn close(a: DB, b: Option<DB>) -> usize {
    let n = b.is_some() as usize;
    drop(b);
    drop(a);
    n
}


fn write(s: &'static mut Stream, p: Vec<Vec<(Box<[u8]>, Box<[u8]>)>>) -> Roots {
    let _ = p; roots(&write_batch(s, EvmKvsMsg::Done))
}

fn greet(s: &'static mut Stream, g: &'static net_utils::gossip::TcpGreeting) -> Roots {
    roots(&s.write_bincode(g, false, "greeting"))
}

fn main() {
    black_box(write as *const ());
    black_box(pages as *const ());
    black_box(close as *const ());
    black_box(pages2 as *const ());
    black_box(greet as *const ());
}
