trait Sink {
    fn put(&mut self, s: &str) -> usize;
}
fn build(tag: &bool, sink: &mut &mut dyn Sink) -> usize {
    sink.put(if !*tag { "infra" } else { "trade" })
}
fn main() {
    std::hint::black_box(build as *const ());
}
