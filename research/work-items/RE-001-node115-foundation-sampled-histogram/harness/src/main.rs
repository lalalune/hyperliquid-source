fn main() {
    let s = Box::leak(Box::new(base::sampled::SampledHistogram::new()));
    for i in 0..std::env::args().count() {
        s.observe(i as f64);
    }
}
