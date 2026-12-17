
#[derive(Serialize)]
pub struct Latency {
    time: Stamp,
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

#[inline(never)]
pub fn line(liner: &mut base::records::Liner, now: &NaiveDateTime, record: &Latency) {
    base::records::put(liner, now, record)
}
