use serde::Serialize;
#[derive(Serialize)]
pub struct Stats {
    #[serde(serialize_with = "clock")]
    time: NaiveDateTime,
    total_n: u64,
    total_mean: f64,
    n_buffer: u64,
    work_frac: Option<f64>,
    mean: f64,
    med: f64,
    p90: f64,
    p95: f64,
    max: f64,
    std_dev: f64,
    bucket_mean: Option<f64>,
    bucket_work_frac: Option<f64>,
    bucket_n: Option<u64>,
    bucket_n_orig: Option<u64>,
    is_subsampled: bool,
}

fn clock<S: serde::Serializer>(t: &NaiveDateTime, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(t)
}

#[derive(Serialize)]
pub struct Delta {
    #[serde(serialize_with = "clock")]
    time: NaiveDateTime,
    n: u64,
    delta: i64,
}

#[derive(Serialize)]
pub struct Sample {
    #[serde(serialize_with = "clock")]
    time: NaiveDateTime,
    n: u64,
    n_orig: u64,
    median: f64,
    mean: f64,
    p95: f64,
    max: f64,
    work_frac: Option<f64>,
}

pub fn writers() {
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    use crate::records::{frame, renew};
    std::hint::black_box(frame::<&Sample> as *const ());
    std::hint::black_box(renew::<Sample> as *const ());
    std::hint::black_box(frame::<Stats> as *const ());
    std::hint::black_box(frame::<Delta> as *const ());
    std::hint::black_box(renew::<Stats> as *const ());
    std::hint::black_box(renew::<Delta> as *const ());
}
