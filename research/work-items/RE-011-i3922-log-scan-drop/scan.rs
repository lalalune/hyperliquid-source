// Static model of eth_getLogs. Store and limiter boundaries are separately compared.
use std::collections::HashSet;
use std::hash::{BuildHasherDefault, DefaultHasher};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

type Hash = [u8; 32];
type Bloom = [u8; 256];
#[repr(C)]
struct FilterSet<T> {
    set: HashSet<T, BuildHasherDefault<DefaultHasher>>,
    seed: u64,
    blooms: OnceLock<Vec<Bloom>>,
}
#[derive(Clone, Copy)]
enum Tag {
    Latest,
    Finalized,
    Safe,
    Earliest,
    Pending,
    Number(u64),
}
#[derive(Clone, Copy)]
enum Bounds {
    Range { from: Option<Tag>, to: Option<Tag> },
    Hash(Hash),
}
#[repr(C)]
struct Filter {
    bounds: Bounds,
    addresses: FilterSet<[u8; 20]>,
    topics: [FilterSet<Hash>; 4],
}
#[derive(Clone)]
struct Entry {
    address: [u8; 20],
    topics: Vec<Hash>,
    data: bytes::Bytes,
}
struct Log {
    inner: Entry,
    block_hash: Option<Hash>,
    block_number: Option<u64>,
    block_timestamp: Option<u64>,
    transaction_hash: Option<Hash>,
    transaction_index: Option<u64>,
    log_index: Option<u64>,
    removed: bool,
}
struct Quota(u64);

// Interfaces to operations outside this cancellation comparison.
// Synthetic successful answers drive only the independent probe tests.
#[inline(never)]
fn resolve(store: &Store, bound: Bounds, head: u64) -> Result<(u64, u64), RangeReadError> {
    std::hint::black_box((store, bound));
    std::hint::black_box(Ok((0, head)))
}
#[inline(never)]
fn charged(limits: &Quota, extra: &Extra, count: u64) -> bool {
    std::hint::black_box((limits, extra, count));
    std::hint::black_box(false)
}
#[inline(never)]
fn address_blooms(f: &Filter) -> Vec<Bloom> {
    std::hint::black_box(f);
    std::hint::black_box(Vec::new())
}
#[inline(never)]
fn topic_blooms(f: &Filter) -> Vec<Vec<Bloom>> {
    std::hint::black_box(f);
    std::hint::black_box(Vec::new())
}
#[inline(never)]
fn collect(
    out: &mut Vec<Log>,
    budget: &mut usize,
    filter: &Filter,
    row: &Row,
) -> Result<(), RangeReadError> {
    std::hint::black_box((out, budget, filter, row));
    std::hint::black_box(Ok(()))
}
fn contains(bloom: &Bloom, candidates: &[Bloom]) -> bool {
    candidates.is_empty()
        || candidates.iter().any(|bits| {
            bits.iter()
                .zip(bloom)
                .all(|(test, available)| test & !available == 0)
        })
}
async fn scan(
    store: &Store,
    filter: Filter,
    quota: &Quota,
    limiter: &Limiter,
    head: u64,
    extra: Extra,
) -> Result<Vec<Log>, RangeReadError> {
    if filter.addresses.set.len() > 1000 || filter.topics.iter().any(|slot| slot.set.len() > 1000) {
        return Err(RangeReadError::StringPayload(format!(
            "query exceeds max addresses or topics per position {}",
            1000u64
        )));
    }
    let (lo, hi) = resolve(store, filter.bounds, head)?;
    let span = hi.checked_sub(lo).ok_or(RangeReadError::Gap)?;
    if span > 1000 {
        return Err(RangeReadError::StringPayload(format!(
            "query exceeds max block range {}",
            1000u64
        )));
    }
    let charge = (span / 5).saturating_sub(1);
    if charge != 0 && charged(quota, &extra, charge) {
        return Err(RangeReadError::E38);
    }
    let permit = if hi.saturating_sub(lo) > 4 {
        Some(
            acquire(limiter, true)
                .await
                .map_err(|_| RangeReadError::E38)?,
        )
    } else {
        None
    };
    let start = Instant::now();
    let mut logs = Vec::new();
    let mut budget = 1 << 20;
    let addresses = address_blooms(&filter);
    let topics = topic_blooms(&filter);
    for first in (lo..=hi).step_by(5) {
        if let Some((_, timeout)) = &permit {
            if start.elapsed().as_secs_f64() >= *timeout {
                return Err(RangeReadError::Elapsed(Duration::from_secs_f64(*timeout)));
            }
        }
        let last = first.saturating_add(4).min(hi);
        let rows = complete(store, first, last, extra).await?;
        for row in rows {
            let bloom = &row.bloom;
            if contains(bloom, &addresses) && topics.iter().all(|c| contains(bloom, c)) {
                collect(&mut logs, &mut budget, &filter, &row)?;
            }
        }
    }
    Ok(logs)
}
// Force code generation for each future destructor, including the two
// nested types referenced independently in the #115 handler poll.
fn expose<T>(value: T) {
    std::hint::black_box(std::ptr::drop_in_place::<T> as unsafe fn(*mut T));
    drop(std::hint::black_box(value));
}
fn witness(
    store: &Store,
    filter: Filter,
    quota: &Quota,
    limiter: &Limiter,
    head: u64,
    extra: Extra,
) {
    expose(store.reader.clone().range_query_inclusive(1, 3, extra));
    expose(tokio::time::timeout(
        Duration::ZERO,
        limiter.pools[0].clone().acquire_owned(),
    ));
    expose(scan(store, filter, quota, limiter, head, extra));
}
fn main() {
    std::hint::black_box(witness as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Waker};

    fn set<T>() -> FilterSet<T> {
        FilterSet {
            set: HashSet::default(),
            seed: 0,
            blooms: OnceLock::new(),
        }
    }

    fn filter() -> Filter {
        Filter {
            bounds: Bounds::Range {
                from: Some(Tag::Earliest),
                to: None,
            },
            addresses: set(),
            topics: std::array::from_fn(|_| set()),
        }
    }

    fn store() -> Store {
        let reader = Reader {
            bytes: vec![1],
            db: Arc::new(0),
            flag: 5,
        };
        Store {
            first: reader.clone(),
            second: reader.clone(),
            reader,
        }
    }

    fn limiter(n: usize) -> Limiter {
        Limiter {
            pools: [0, n].map(|count| Arc::new(Semaphore::new(count))),
            timeouts: [60.0; 2],
            pad: [0; 14],
            id: Mutex::new(()),
        }
    }

    #[test]
    fn initial_and_waiting_for_permit() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let _guard = rt.enter();
        let (store, limiter) = (store(), limiter(0));
        let fresh = || scan(&store, filter(), &Quota(0), &limiter, 5, Extra::default());
        let request = fresh();
        assert_eq!(std::mem::size_of_val(&request), 0x790 - 0x218);
        assert_eq!(std::mem::size_of::<Filter>(), 0x190);
        assert_eq!(std::mem::size_of::<Log>(), 0xd8);
        assert_eq!(std::mem::size_of::<Row>(), 0x3e0);
        assert_eq!(std::mem::offset_of!(Row, bloom), 0x100);
        drop(request);
        let pool = &limiter.pools[1];
        assert_eq!(Arc::strong_count(pool), 1);
        {
            let pending = std::pin::pin!(fresh());
            assert!(pending
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending());
            assert_eq!(Arc::strong_count(pool), 2);
        }
        assert_eq!(Arc::strong_count(pool), 1);
        assert_eq!(pool.available_permits(), 0);
    }

    #[test]
    fn cancelling_archive_read_releases_owned_permit_only_if_taken() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let _guard = rt.enter();
        // Hold the sole worker so the first range read cannot complete.
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let worker = rt.spawn_blocking(move || rx.recv());
        let (store, limiter) = (store(), limiter(1));
        let pool = &limiter.pools[1];
        for (head, available) in [(4, 1), (5, 0)] {
            {
                let fut = std::pin::pin!(scan(
                    &store,
                    filter(),
                    &Quota(0),
                    &limiter,
                    head,
                    Extra::default()
                ));
                assert!(fut
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending());
                assert_eq!(pool.available_permits(), available);
            }
            assert_eq!(pool.available_permits(), 1);
            assert_eq!(Arc::strong_count(pool), 1);
        }
        tx.send(()).unwrap();
        rt.block_on(worker).unwrap().unwrap();
        // Five rows satisfy one full chunk, but not the last singleton of [0,5].
        let result = rt.block_on(scan(
            &store,
            filter(),
            &Quota(0),
            &limiter,
            5,
            Extra::default(),
        ));
        assert!(matches!(result, Err(RangeReadError::Gap)));
        assert_eq!(pool.available_permits(), 1);
    }
}
