// RE-011 #3922. Ownership witness for the fee-history archive range.
// The typed lookup and request fields are boundaries.
struct Request {
    key: u64,
    extra: Extra,
}
type Acquire = fn(u64) -> Result<Store, RangeReadError>;

async fn rows(
    acquire: Acquire,
    request: &Request,
    lo: u64,
    hi: u64,
) -> Result<Vec<Row>, RangeReadError> {
    if hi < lo {
        return Err(RangeReadError::Gap);
    }
    let store = acquire(request.key)?;
    complete(&store, lo, hi, request.extra).await
}

fn expose<T>(value: T) {
    std::hint::black_box(std::ptr::drop_in_place::<T> as unsafe fn(*mut T));
    drop(std::hint::black_box(value));
}

fn main() {
    let extra = Extra::default();
    let request = Request { key: 0, extra };
    expose(fees(
        |_| Err(RangeReadError::Gap),
        3,
        Tag::Number(3),
        None,
        &request,
    ));
    expose(history(
        |_| Err(RangeReadError::Gap),
        3,
        Tag::Number(3),
        None,
        &request,
    ));
    expose(rows(|_| Err(RangeReadError::Gap), &request, 1, 3));
    let reader = Reader {
        bytes: vec![0],
        db: Arc::new(archive::Handle(0)),
        flag: 1,
    };
    expose(reader.clone().range_query_inclusive(1, 3, extra));
    expose(Store {
        first: reader.clone(),
        second: reader.clone(),
        reader,
    });
}
#[derive(Clone, Copy)]
enum Tag {
    Latest,
    Number(u64),
}
type Output = (Vec<u128>, Vec<f64>, Vec<u128>, Vec<f64>, Vec<Vec<u128>>);
async fn history(
    acquire: Acquire,
    count: u64,
    selector: Tag,
    rewards: Option<Vec<f64>>,
    request: &Request,
) -> Result<Output, RangeReadError> {
    if count == 0 {
        return Err(RangeReadError::Gap);
    }
    let hi = match selector {
        Tag::Number(n) => n,
        _ => return Err(RangeReadError::Gap),
    };
    let base = Vec::new();
    let ratio = Vec::new();
    let blob = Vec::new();
    let usage = Vec::new();
    let reward = Vec::new();
    let result = rows(acquire, request, hi.saturating_sub(count - 1), hi).await?;
    std::hint::black_box((rewards, acquire, count, selector, hi, &result));
    Ok((base, ratio, blob, usage, reward))
}
async fn fees(
    acquire: Acquire,
    count: u64,
    selector: Tag,
    rewards: Option<Vec<f64>>,
    request: &Request,
) {
    if std::hint::black_box(false) {
        return;
    }
    let mode = std::hint::black_box(false);
    let context = std::hint::black_box(request);
    let result = history(acquire, count, selector, rewards, request).await;
    std::hint::black_box((context, mode, &result));
}
