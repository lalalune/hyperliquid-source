use base::{lu::Short, time::{sleep_seconds, Cadence}, *};
use chrono::Utc;
use critical::{report, Options};
use net_utils::channel::Sender;
use parking_lot::Mutex;
use std::sync::Arc;

pub enum Fail {
    Stream(Error),
    F46,
    F47,
    F48,
    F49,
    F50,
    F51,
    F52,
    F53,
    F54,
    F55,
    F56,
    F57,
    F58,
    F59,
    F60,
    F61,
    F62,
    F63,
    F64,
    F65,
    F66,
    F67,
}

pub struct Batch { blocks: Vec<Signed>, round: CommittedRound }
pub struct Waiting { batch: Batch, limit: Round }

#[repr(C)]
pub struct Stream { a: [u64; 25], sender: Sender<Event>, state: Arc<Mutex<State>>, config: Arc<u64>, b: [u64; 2], last_send_round: Round }

macro_rules! crit { ($($t:tt)*) => {{ report(Options::default().on(), format_args!($($t)*)) }} }
impl Stream {
    /// Stand-in for 0x5a81650, rebuilt in wave 40.
    #[inline(never)]
    pub fn apply(&mut self, batch: Batch) -> Result<Option<Waiting>, Fail> {
        std::hint::black_box((&batch, &self.a));
        if self.a[0] == 7 { return Err(Fail::F46); }
        Ok(std::hint::black_box(None))
    }

    /// Stand-in for 0x5a89540.
    #[inline(never)]
    pub fn admit(&mut self, block: Signed) -> Result<Option<Batch>, Fail> {
        std::hint::black_box((&block, &self.a));
        if self.a[0] == 7 { return Err(Fail::F46); }
        Ok(std::hint::black_box(None))
    }

    async fn wait(&mut self, batch: Batch) -> Result<(), Fail> {
        let mut cadence = Cadence::new(60.0);
        cadence.start(Utc::now());
        let mut pending = batch;
        loop {
            if self.sender.is_closed() {
                base::warn!("client block receiver closed while waiting for execution");
                return Err(Fail::F57);
            }
            match self.apply(pending)? {
                None => return Ok(()),
                Some(Waiting { batch, limit }) => {
                    if cadence.tick(&Utc::now()) {
                        let committed_round = batch.round;
                        let n_batch_blocks = batch.blocks.len();
                        crit!("{} @@ [committed_round: {:?}] @ [final_until: {:?}] @ [self.last_send_round: {:?}] @ [n_batch_blocks: {:?}]", Short(format_args!("nv stream is waiting")), Short(&committed_round), Short(&limit), Short(&self.last_send_round), Short(&n_batch_blocks));
                    }
                    pending = batch;
                    sleep_seconds(0.01).await;
                }
            }
        }
    }

    pub async fn push(&mut self, block: Signed) -> Result<(), Fail> {
        if let Some(batch) = self.admit(block)? {
            self.wait(batch).await
        } else {
            Ok(())
        }
    }
}

/// Two callers that await the function directly.
async fn feed(stream: &mut Stream, blocks: Vec<Signed>) -> Result<(), Fail> {
    for block in blocks { stream.push(block).await?; }
    Ok(())
}
async fn feed_one(stream: &mut Stream, block: Signed) -> Result<(), Fail> {
    stream.push(block).await?;
    sleep_seconds(2.0).await;
    Ok(())
}
type Step<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), Fail>> + 'a>>;
#[inline(never)] pub fn start<'a>(stream: &'a mut Stream, blocks: Vec<Signed>) -> Step<'a> { Box::pin(feed(stream, blocks)) }
#[inline(never)] pub fn start_one<'a>(stream: &'a mut Stream, block: Signed) -> Step<'a> { Box::pin(feed_one(stream, block)) }

// Other users of the delay, without a claim about the node.
type Task<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = u64> + 'a>>;
async fn nap1(x: &mut u64) -> u64 { while *x > 3 { sleep_seconds(1.0).await; *x -= 1; } *x }
async fn nap2(x: &mut u64, y: String) -> u64 { sleep_seconds(*x as f64).await; base::time::wait(*x as f64).await; *x + y.len() as u64 }
#[inline(never)] pub fn task1<'a>(x: &'a mut u64) -> Task<'a> { Box::pin(nap1(x)) }
#[inline(never)] pub fn task2<'a>(x: &'a mut u64, y: String) -> Task<'a> { Box::pin(nap2(x, y)) }
